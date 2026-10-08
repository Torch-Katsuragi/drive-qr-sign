"""書類の取得と書き戻し。

Drive 実装はまだ無い。ここを Protocol にしてあるのは、
「書類はユーザーのストレージに住み、アプリは倉庫を持たない」という設計を
型の側から守るため。アプリ内に書類を溜め込む実装が生えたら、この Protocol が邪魔をする。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


class DocumentNotFound(Exception):
    pass


class TooManyDeclines(Exception):
    """1つの書類に書き留められる差し戻しの数を超えた。"""


def field_mark(field_name: str) -> str:
    """埋まっている欄を書類の外に書き留めるときの短い印。欄名そのものは書かない。"""
    return hashlib.sha256(field_name.encode("utf-8")).hexdigest()[:8]


def person_mark(email: str) -> str:
    """差し戻した人を一覧で見分けるための短い印。大文字小文字は区別しない。"""
    return field_mark(email.strip().lower())


@dataclass(frozen=True)
class SharedDocument:
    """一覧に並べる1件。中身は落とさず、名前とハッシュだけを持つ。

    filled は、いまの中身について書き留めてある「埋まっている欄」の印（field_mark）。
    書き留めが無いか、書き留めた後に中身が変わっていれば None で、そのときは
    中身を落として確かめるしかない。

    declined は差し戻した人の印（person_mark）。中身とは対にしない——
    差し戻しは「この回覧に対して」の意思表示で、後から誰かが押しても消えない。
    """

    file_id: str
    name: str
    content_hash: str | None = None
    filled: frozenset[str] | None = None
    declined: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Decline:
    """差し戻しの1件。理由は書類の作成者に届ける側（Drive のコメント）にだけ置く。"""

    email: str
    at: str  # 受け付けた日時（JST, ISO 8601）


class DocumentStore(Protocol):
    def fetch(self, file_id: str) -> bytes:
        """署名対象の PDF を丸ごと取ってくる。"""

    def store_signed(self, file_id: str, data: bytes) -> str:
        """署名済み PDF を書き戻し、その版を表す文字列を返す。"""

    def content_hash(self, file_id: str) -> str | None:
        """いまの中身のハッシュ。落とさずに「同じ中身か」を確かめるためのもの。

        省略可（実装が無ければ、毎回そのまま取りに行くだけ）。
        """

    def web_url(self, file_id: str) -> str | None:
        """人がその書類を開くための URL。省略可（無ければアプリが PDF を配る）。"""

    def shared_with(self, email: str) -> list[SharedDocument]:
        """その人が見られる PDF の一覧。省略可（無ければ一覧画面は使えない）。

        ⚠ここが「一覧に出してよいか」の判定そのもの。返したものは、その人に
        見せてよい書類として扱われる。
        """

    def record_filled(self, file_id: str, content_hash: str, filled: list[str]) -> None:
        """この中身で埋まっている欄を書き留める。次の一覧で filled として返す。

        省略可（無ければ一覧のたびに中身を確かめる）。
        """

    def declines(self, file_id: str) -> list[Decline]:
        """この書類を差し戻している人。省略可（無ければ差し戻しは使えない）。"""

    def record_decline(self, file_id: str, email: str, at: str, reason: str) -> None:
        """差し戻しを書き留め、理由を書類の作成者に届ける。PDF の中身は変えない。"""

    def withdraw_decline(self, file_id: str, email: str, at: str) -> None:
        """差し戻しを取り下げる。取り下げたことも作成者に届ける。"""


class LocalDocumentStore:
    """ローカルのディレクトリを Drive の代わりに使う開発用の実装。

    書き戻しは別名保存（`<file_id>.signed.pdf`）。
    元ファイルへの増分更新で Drive の版管理に乗せるかは未決事項（docs/DESIGN.md）。
    """

    def __init__(self, root: Path | str):
        self.root = Path(root)

    def _check(self, file_id: str) -> None:
        # file id をそのままパスにすると ../ で外に出られる
        if "/" in file_id or "\\" in file_id or file_id in {"", ".", ".."}:
            raise DocumentNotFound(f"file id が不正: {file_id!r}")

    def fetch(self, file_id: str) -> bytes:
        """署名済みがあればそちらを返す。

        2人目の署名は1人目の署名が入った PDF に対して行う（PAdES の増分更新で
        先の署名は保たれる）。元ファイルを返すと、後から押した人が
        前の人の署名を消してしまう。
        """
        self._check(file_id)
        for path in (self.root / f"{file_id}.signed.pdf", self.root / f"{file_id}.pdf"):
            if path.is_file():
                return path.read_bytes()
        raise DocumentNotFound(f"見つからない: {file_id}")

    def store_signed(self, file_id: str, data: bytes) -> str:
        self._check(file_id)
        out = self.root / f"{file_id}.signed.pdf"
        out.write_bytes(data)
        return out.name

    def shared_with(self, email: str) -> list[SharedDocument]:
        """置いてある書類を全部返す。

        ローカルには共有設定が無いので、誰に対しても全件になる。開発用サーバでは
        名簿に載っている人だけがログインできる前提で、それで足りる。
        """
        found = []
        for path in sorted(self.root.glob("*.pdf")):
            if path.name.endswith(".signed.pdf"):
                continue
            file_id = path.stem
            declined = frozenset(person_mark(d.email) for d in self.declines(file_id))
            found.append(
                SharedDocument(file_id, path.name, self.content_hash(file_id), declined=declined)
            )
        return found

    # 差し戻しは横に置いた JSON に、作成者への知らせはテキストに積む（Drive のコメントの代わり）

    def _declines_path(self, file_id: str) -> Path:
        self._check(file_id)
        return self.root / f"{file_id}.declines.json"

    def _read_declines(self, file_id: str) -> dict[str, str]:
        import json

        path = self._declines_path(file_id)
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}

    def _write_declines(self, file_id: str, declines: dict[str, str]) -> None:
        import json

        self._declines_path(file_id).write_text(
            json.dumps(declines, ensure_ascii=False), encoding="utf-8"
        )

    def _comment(self, file_id: str, text: str) -> None:
        with (self.root / f"{file_id}.comments.txt").open("a", encoding="utf-8") as out:
            out.write(text + "\n\n")

    def declines(self, file_id: str) -> list[Decline]:
        return [Decline(email, at) for email, at in self._read_declines(file_id).items()]

    def record_decline(self, file_id: str, email: str, at: str, reason: str) -> None:
        declines = self._read_declines(file_id)
        declines[email.strip().lower()] = at
        self._write_declines(file_id, declines)
        self._comment(file_id, decline_comment(email, at, reason))

    def withdraw_decline(self, file_id: str, email: str, at: str) -> None:
        declines = self._read_declines(file_id)
        declines.pop(email.strip().lower(), None)
        self._write_declines(file_id, declines)
        self._comment(file_id, withdraw_comment(email, at))

    def content_hash(self, file_id: str) -> str | None:
        import hashlib

        self._check(file_id)
        for path in (self.root / f"{file_id}.signed.pdf", self.root / f"{file_id}.pdf"):
            if path.is_file():
                return hashlib.md5(path.read_bytes()).hexdigest()
        return None


def decline_comment(email: str, at: str, reason: str) -> str:
    """作成者に届ける差し戻しの文面。"""
    return f"【差し戻し】{email}\n{reason}\n（{at} drive-qr-sign）"


def withdraw_comment(email: str, at: str) -> str:
    """作成者に届ける、差し戻しを取り下げたという文面。"""
    return f"【差し戻しの取り下げ】{email}\n（{at} drive-qr-sign）"
