"""Google Drive を書類の置き場として使う。

アプリはサービスアカウントとして Drive を触る。触れるのは**共有された書類だけ**で、
組織は回覧する書類（またはフォルダ）をそのアカウントに共有することで許可を与える。
つまりアクセス制御は Drive の共有設定そのもので、アプリ側に名簿は要らない。

> [!WARNING] ここが乗っ取られたときの被害範囲
> サービスアカウントに共有されている書類は、読まれるし上書きもされる。
> だから ①共有は回覧期間に限る ②署名鍵は KMS に置いて持ち出せなくする
> ③署名要求をアプリが消せない場所に記録する、の3つで受ける（docs/DESIGN.md）。

書き戻しは**原本の新しい版として上書き**する。別ファイルに逃がすと原本と署名済みが
割れて、QR やリンクが指す原本にいつまでも署名が入らない状態になるため。
消された場合の復元は Google Vault（Business Plus 以上）に委ねる。
"""

from __future__ import annotations

import io
import threading
from pathlib import Path

from .documents import (
    Decline,
    DocumentNotFound,
    SharedDocument,
    TooManyDeclines,
    decline_comment,
    field_mark,
    person_mark,
    withdraw_comment,
)

DRIVE_SCOPE = "https://www.googleapis.com/auth/drive"
PDF_MIME = "application/pdf"

# 埋まっている欄の書き留め（appProperties。このアプリにしか見えない）。
# 値は1つ124バイトまで（鍵と値の合計）、アプリごとに1ファイル30個まで、という Drive の枠に収める。
# 印（8文字）を15個ずつ詰めて FILLED_SLOTS 個に分け、どの中身についてのものかを FILLED_HASH_KEY に置く
FILLED_HASH_KEY = "fm"
FILLED_KEY = "f{}"
FILLED_SLOTS = 19  # 285欄まで。残りの枠は差し戻しに回す（以前は29）
MARKS_PER_SLOT = 15

# 差し戻し。1人1つ、鍵は `x<その人の印>`、値は `<日時>|<アドレス>`。
# 30個の枠のうち、埋まっている欄の書き留めが使わない分（30 - 1 - FILLED_SLOTS）まで
DECLINE_PREFIX = "x"
DECLINE_SLOTS = 30 - 1 - FILLED_SLOTS


def _decode_declines(properties: dict | None) -> list[Decline]:
    declines = []
    for key, value in (properties or {}).items():
        if key.startswith(DECLINE_PREFIX) and value and "|" in value:
            at, email = value.split("|", 1)
            declines.append(Decline(email, at))
    return declines


def _encode_filled(content_hash: str, filled: list[str]) -> dict[str, str | None]:
    marks = sorted({field_mark(name) for name in filled})
    slots = ["".join(marks[i : i + MARKS_PER_SLOT]) for i in range(0, len(marks), MARKS_PER_SLOT)]
    if len(slots) > FILLED_SLOTS:
        # 書き切れない。書き留めないでおけば、一覧は中身を確かめる側へ落ちる
        return {FILLED_HASH_KEY: None}
    properties: dict[str, str | None] = {FILLED_HASH_KEY: content_hash}
    for index in range(FILLED_SLOTS):
        # 前に書いた分が残らないよう、使わない枠は消す
        properties[FILLED_KEY.format(index)] = slots[index] if index < len(slots) else None
    return properties


def _decode_filled(properties: dict | None, content_hash: str | None) -> frozenset[str] | None:
    """いまの中身についての書き留めなら、その印の集合。古い・無いなら None。"""
    if not properties or not content_hash or properties.get(FILLED_HASH_KEY) != content_hash:
        return None
    marks = set()
    for index in range(FILLED_SLOTS):
        packed = properties.get(FILLED_KEY.format(index)) or ""
        marks.update(packed[i : i + 8] for i in range(0, len(packed), 8))
    return frozenset(marks)


def service_account_email(credentials_file: Path | str) -> str:
    """鍵ファイルからサービスアカウントのアドレスを読む。自分の共有を外すのに要る。"""
    import json

    return json.loads(Path(credentials_file).read_text(encoding="utf-8"))["client_email"]


def build_service(credentials_file: Path | str):
    """サービスアカウントの鍵ファイルから Drive クライアントを作る。

    本番（Cloud Run）では鍵ファイルを置かず、実行環境に紐づいたサービスアカウントを
    そのまま使う（`google.auth.default()`）。鍵ファイルは開発用の逃げ道。
    """
    from google.oauth2 import service_account
    from googleapiclient.discovery import build

    credentials = service_account.Credentials.from_service_account_file(
        str(credentials_file), scopes=[DRIVE_SCOPE]
    )
    return build("drive", "v3", credentials=credentials, cache_discovery=False)


def build_default_service():
    """実行環境のサービスアカウントで Drive クライアントを作る（鍵ファイル無し）。"""
    import google.auth
    from googleapiclient.discovery import build

    credentials, _ = google.auth.default(scopes=[DRIVE_SCOPE])
    return build("drive", "v3", credentials=credentials, cache_discovery=False)


class DriveDocumentStore:
    """DocumentStore の Drive 実装。

    ⚠googleapiclient のクライアントは**スレッドをまたいで共有できない**（下の httplib2 が
    1本の接続を使い回すため）。同時に来た要求どうしで読み取りが混ざり、タイムアウトや
    「見つからない」になる（実測: 6本同時に落とすと2本がタイムアウト）。
    だから作り方（factory）を受け取り、スレッドごとに1つずつ持つ。
    """

    def __init__(self, service=None, *, factory=None):
        if (service is None) == (factory is None):
            raise ValueError("service か factory のどちらか一方を渡す")
        self._fixed = service
        self._factory = factory
        self._local = threading.local()

    @property
    def _service(self):
        if self._fixed is not None:
            return self._fixed  # テスト用の偽物。スレッドは気にしない
        service = getattr(self._local, "service", None)
        if service is None:
            service = self._local.service = self._factory()
        return service

    def fetch(self, file_id: str) -> bytes:
        try:
            return self._service.files().get_media(fileId=file_id).execute()
        except Exception as exc:
            # 共有されていないファイルも「見つからない」として扱う。
            # 存在の有無を問い合わせ元に教えない
            raise DocumentNotFound(f"取得できない: {file_id}") from exc

    def web_url(self, file_id: str) -> str:
        """人が Drive で開くための URL。

        アプリの PDF 配信ではなく本家を指す。版履歴もコメントもそちらにあるし、
        署名者はすでにこのファイルを共有されている（それがアクセスの根拠でもある）。
        """
        return f"https://drive.google.com/file/d/{file_id}/view"

    def content_hash(self, file_id: str) -> str | None:
        """いま Drive にある中身の MD5。落とさずに「同じ中身か」を確かめるために使う。

        本体のダウンロードは1MB級で1秒前後かかるが、これは数百バイトで済む。

        ⚠版番号ではなく**中身**で見る。版番号は「いつ読んだか」との対応が取れず、
        読んだ直後に他の人が書き戻すと、古い中身に新しい版番号が付いてしまう
        （それで上書き事故が起きるところだった。テストで露見）。
        """
        try:
            result = self._service.files().get(fileId=file_id, fields="md5Checksum").execute()
        except Exception:
            return None  # 分からなければ「変わったかもしれない」として扱わせる
        return result.get("md5Checksum")

    def store_signed(self, file_id: str, data: bytes) -> str:
        """署名済みを原本の新しい版として書き戻す。

        版が積まれるだけで file id は変わらないので、紙に刷った QR も
        Drive のリンクも、そのまま最新の署名済みを指し続ける。
        """
        from googleapiclient.http import MediaIoBaseUpload

        media = MediaIoBaseUpload(io.BytesIO(data), mimetype=PDF_MIME, resumable=False)
        result = (
            self._service.files()
            .update(fileId=file_id, media_body=media, fields="id,version")
            .execute()
        )
        return str(result.get("version") or result.get("id") or file_id)

    def revoke_own_access(self, file_id: str, own_email: str) -> bool:
        """この書類に対する自分（アプリ）の共有を外す。外せたら True。

        回覧が終わった書類をサービスアカウントから見え続けさせないための操作。
        乗っ取られたときに読まれる範囲を「いま回覧中のもの」に縮めるのが狙いで、
        ここが共有期間を限る仕組みの実体になる。

        外したあとアプリはその書類に触れなくなる（署名ページも開けなくなる）。
        書類そのものは組織の Drive に残るので、Drive で普通に開けばよい。
        """
        try:
            response = (
                self._service.permissions()
                .list(fileId=file_id, fields="permissions(id,emailAddress,type)")
                .execute()
            )
        except Exception as exc:
            raise DocumentNotFound(f"共有設定を読めない: {file_id}") from exc

        wanted = own_email.strip().lower()
        for permission in response.get("permissions", []):
            if (permission.get("emailAddress") or "").strip().lower() == wanted:
                self._service.permissions().delete(
                    fileId=file_id, permissionId=permission["id"]
                ).execute()
                return True
        return False

    def shared_with(self, email: str) -> list[SharedDocument]:
        """その人に共有されていて、アプリからも見える PDF の一覧。

        アプリに見えるのは回覧中の書類だけ（回覧を終えたら共有を外す）なので、
        これがそのまま「その人の回覧中の書類」になる。専用の台帳は要らない。

        ⚠グループ宛ての共有は拾えない（Drive の検索がグループの中身を展開しない）。
        「リンクを知っている全員」への共有も、その人宛てではないので出ない。
        """
        # 検索式の文字列リテラルに入れるので、引用符とバックスラッシュを逃がす
        who = email.strip().lower().replace("\\", "\\\\").replace("'", "\\'")
        query = (
            f"mimeType='{PDF_MIME}' and trashed=false and "
            f"('{who}' in readers or '{who}' in writers or '{who}' in owners)"
        )
        found: list[SharedDocument] = []
        page_token = None
        while True:
            response = (
                self._service.files()
                .list(
                    q=query,
                    fields="nextPageToken, files(id, name, md5Checksum, appProperties)",
                    orderBy="modifiedTime desc",
                    pageSize=100,
                    pageToken=page_token,
                    supportsAllDrives=True,
                    includeItemsFromAllDrives=True,
                )
                .execute()
            )
            for item in response.get("files", []):
                content_hash = item.get("md5Checksum")
                properties = item.get("appProperties")
                found.append(
                    SharedDocument(
                        item["id"],
                        item.get("name") or item["id"],
                        content_hash,
                        _decode_filled(properties, content_hash),
                        frozenset(person_mark(d.email) for d in _decode_declines(properties)),
                    )
                )
            page_token = response.get("nextPageToken")
            if not page_token:
                return found

    def record_filled(self, file_id: str, content_hash: str, filled: list[str]) -> None:
        """この中身で埋まっている欄を、ファイルのメタデータに書き留める。

        一覧はこれを見て、中身を落とさずに「押したか」を分ける。書類が溜まっても
        一覧を開くたびに全件を落とさずに済むのはこのため。中身のハッシュも一緒に
        置くので、アプリの外で中身が変わった書類は古い書き留めとして無視される。

        ⚠中身は変えない（md5 はそのまま）。ただし Drive の更新日時は進む。
        """
        self._service.files().update(
            fileId=file_id,
            body={"appProperties": _encode_filled(content_hash, filled)},
            fields="id",
            supportsAllDrives=True,
        ).execute()

    def declines(self, file_id: str) -> list[Decline]:
        try:
            result = (
                self._service.files()
                .get(fileId=file_id, fields="appProperties", supportsAllDrives=True)
                .execute()
            )
        except Exception as exc:
            raise DocumentNotFound(f"取得できない: {file_id}") from exc
        return _decode_declines(result.get("appProperties"))

    def record_decline(self, file_id: str, email: str, at: str, reason: str) -> None:
        """差し戻しを appProperties に書き留め、理由を Drive のコメントとして残す。

        コメントにするのは、作成者へ知らせる仕組みを自前で持たないため。
        Drive はファイルのオーナーに新しいコメントをメールで知らせる。
        理由は appProperties には置かない（124バイトに収まらないし、アプリにしか見えない）。
        """
        key = DECLINE_PREFIX + person_mark(email)
        value = f"{at}|{email.strip().lower()}"
        if len((key + value).encode("utf-8")) > 124:
            raise TooManyDeclines("メールアドレスが長すぎて、差し戻しを書き留められません")
        others = [d for d in self.declines(file_id) if person_mark(d.email) != person_mark(email)]
        if len(others) >= DECLINE_SLOTS:
            raise TooManyDeclines(
                f"この書類はすでに{len(others)}人が差し戻しています。作成者に直接伝えてください"
            )
        self._set_property(file_id, key, value)
        self._comment(file_id, decline_comment(email, at, reason))

    def withdraw_decline(self, file_id: str, email: str, at: str) -> None:
        self._set_property(file_id, DECLINE_PREFIX + person_mark(email), None)
        self._comment(file_id, withdraw_comment(email, at))

    def _set_property(self, file_id: str, key: str, value: str | None) -> None:
        # ⚠中身は変えないが、Drive の更新日時は進む（record_filled と同じ）
        self._service.files().update(
            fileId=file_id,
            body={"appProperties": {key: value}},
            fields="id",
            supportsAllDrives=True,
        ).execute()

    def _comment(self, file_id: str, text: str) -> None:
        self._service.comments().create(
            fileId=file_id, body={"content": text}, fields="id"
        ).execute()

    def can_read(self, file_id: str, email: str) -> bool:
        """その人が Drive 上でこの書類を見られるか。

        アプリが名簿で判定するのではなく、Drive の共有設定に従う。
        ⚠グループ共有は展開されない（permissions にはグループが1件出るだけで、
        その中の個人までは分からない）。グループを使う組織では、これだけに頼らない。
        """
        try:
            response = (
                self._service.permissions()
                .list(fileId=file_id, fields="permissions(emailAddress,type,role)")
                .execute()
            )
        except Exception as exc:
            raise DocumentNotFound(f"共有設定を読めない: {file_id}") from exc

        wanted = email.strip().lower()
        for permission in response.get("permissions", []):
            # リンクを知っている全員／ドメイン全体に共有されている場合は誰でも読める。
            # それを選んだのは組織なので、アプリは追認する
            if permission.get("type") in {"anyone", "domain"}:
                return True
            if (permission.get("emailAddress") or "").strip().lower() == wanted:
                return True
        return False
