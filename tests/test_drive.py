"""Drive を書類の置き場として使う層。

Google には出ない。Drive API の返しを差し替えて、こちら側のふるまいだけを見る。
"""

from __future__ import annotations

import pytest

from drive_qr_sign.documents import DocumentNotFound, TooManyDeclines, field_mark, person_mark
from drive_qr_sign.drive import DECLINE_SLOTS, DriveDocumentStore


class FakeRequest:
    def __init__(self, result, error: Exception | None = None):
        self._result = result
        self._error = error

    def execute(self):
        if self._error:
            raise self._error
        return self._result


class FakeFiles:
    def __init__(self, drive: "FakeDrive"):
        self._drive = drive

    def get(self, fileId: str, fields=None, supportsAllDrives=None):
        return FakeRequest({"appProperties": dict(self._drive.app_properties.get(fileId, {}))})

    def get_media(self, fileId: str):
        if fileId not in self._drive.contents:
            return FakeRequest(None, error=RuntimeError("404"))
        return FakeRequest(self._drive.contents[fileId])

    def list(self, **kwargs):
        self._drive.list_calls.append(kwargs)
        token = kwargs.get("pageToken")
        return FakeRequest(self._drive.pages[int(token) if token else 0])

    def update(self, fileId: str, media_body=None, fields=None, body=None, supportsAllDrives=None):
        if body is not None:
            # メタデータだけの更新。None の鍵は消す（Drive と同じ）
            properties = self._drive.app_properties.setdefault(fileId, {})
            for key, value in body.get("appProperties", {}).items():
                if value is None:
                    properties.pop(key, None)
                else:
                    properties[key] = value
            return FakeRequest({"id": fileId})
        self._drive.contents[fileId] = media_body.getbytes(0, media_body.size())
        self._drive.versions[fileId] = self._drive.versions.get(fileId, 1) + 1
        return FakeRequest({"id": fileId, "version": str(self._drive.versions[fileId])})


class FakeComments:
    def __init__(self, drive: "FakeDrive"):
        self._drive = drive

    def create(self, fileId: str, body: dict, fields=None):
        self._drive.posted.setdefault(fileId, []).append(body["content"])
        return FakeRequest({"id": "c"})


class FakePermissions:
    def __init__(self, drive: "FakeDrive"):
        self._drive = drive

    def list(self, fileId: str, fields=None):
        if fileId not in self._drive.shares:
            return FakeRequest(None, error=RuntimeError("404"))
        return FakeRequest({"permissions": self._drive.shares[fileId]})

    def delete(self, fileId: str, permissionId: str):
        self._drive.shares[fileId] = [
            p for p in self._drive.shares[fileId] if p.get("id") != permissionId
        ]
        return FakeRequest({})


class FakeDrive:
    """googleapiclient の Resource のうち、こちらが使う分だけを真似る。"""

    def __init__(self, contents: dict, shares: dict | None = None):
        self.contents = dict(contents)
        self.shares = dict(shares or {})
        self.versions: dict[str, int] = {}
        self.app_properties: dict[str, dict] = {}
        # files.list の返し（ページごと）と、呼ばれたときの引数
        self.pages: list[dict] = [{"files": []}]
        self.list_calls: list[dict] = []
        self.posted: dict[str, list[str]] = {}  # 付けたコメント

    def files(self):
        return FakeFiles(self)

    def permissions(self):
        return FakePermissions(self)

    def comments(self):
        return FakeComments(self)


@pytest.fixture
def store():
    drive = FakeDrive(
        contents={"doc-1": b"%PDF-1.7 original"},
        shares={
            "doc-1": [
                {"id": "p1", "emailAddress": "Kumiaicho@example.test", "type": "user", "role": "writer"},
                {
                    "id": "p2",
                    "emailAddress": "app@project.iam.gserviceaccount.com",
                    "type": "user",
                    "role": "writer",
                },
            ],
            "link-shared": [{"id": "p3", "type": "anyone", "role": "reader"}],
        },
    )
    return DriveDocumentStore(drive), drive


def test_fetch_returns_the_bytes(store):
    document_store, _ = store
    assert document_store.fetch("doc-1") == b"%PDF-1.7 original"


def test_unshared_file_looks_like_a_missing_file(store):
    """共有されていないことを問い合わせ元に教えない（存在の有無を漏らさない）。"""
    document_store, _ = store
    with pytest.raises(DocumentNotFound):
        document_store.fetch("someone-elses-doc")


def test_store_signed_overwrites_the_original(store):
    """別ファイルに逃がさず、原本の新しい版として上書きする。

    逃がすと QR やリンクが指す原本にいつまでも署名が入らない。
    """
    document_store, drive = store
    document_store.store_signed("doc-1", b"%PDF-1.7 signed")

    assert drive.contents["doc-1"] == b"%PDF-1.7 signed"
    assert document_store.fetch("doc-1") == b"%PDF-1.7 signed"


def test_store_signed_reports_the_new_version(store):
    document_store, _ = store
    first = document_store.store_signed("doc-1", b"a")
    second = document_store.store_signed("doc-1", b"b")
    assert first != second


def test_can_read_follows_the_sharing_settings(store):
    """アプリの名簿ではなく Drive の共有設定で決まる。"""
    document_store, _ = store
    assert document_store.can_read("doc-1", "kumiaicho@example.test")  # 大文字小文字は無視
    assert not document_store.can_read("doc-1", "yoso@example.test")


def test_link_shared_file_is_readable_by_anyone(store):
    """「リンクを知っている全員」を選んだのは組織なので、アプリは追認する。"""
    document_store, _ = store
    assert document_store.can_read("link-shared", "dare@example.test")


APP = "app@project.iam.gserviceaccount.com"


def test_revoking_own_access_ends_the_circulation(store):
    """回覧が終わった書類をアプリから見えなくする。

    乗っ取られたときに読まれる範囲を「いま回覧中のもの」に縮めるための操作。
    """
    document_store, drive = store

    assert document_store.revoke_own_access("doc-1", APP) is True
    assert all(p.get("emailAddress") != APP for p in drive.shares["doc-1"])
    # 外したら自分では読めなくなる（他の共有相手はそのまま）
    assert not document_store.can_read("doc-1", APP)
    assert document_store.can_read("doc-1", "kumiaicho@example.test")


def test_revoking_twice_is_harmless(store):
    document_store, _ = store
    assert document_store.revoke_own_access("doc-1", APP) is True
    assert document_store.revoke_own_access("doc-1", APP) is False


def test_shared_with_asks_drive_for_that_persons_pdfs(store):
    """一覧は Drive の検索に任せる。アプリは台帳を持たない。"""
    document_store, drive = store
    drive.pages = [
        {"files": [{"id": "a", "name": "支出調書.pdf", "md5Checksum": "h1"}], "nextPageToken": "1"},
        {"files": [{"id": "b", "name": "稟議書.pdf", "md5Checksum": "h2"}]},
    ]

    found = document_store.shared_with("Kumiaicho@Example.test")

    assert [(d.file_id, d.name, d.content_hash) for d in found] == [
        ("a", "支出調書.pdf", "h1"),
        ("b", "稟議書.pdf", "h2"),
    ]
    query = drive.list_calls[0]["q"]
    assert "mimeType='application/pdf'" in query
    assert "trashed=false" in query
    assert "'kumiaicho@example.test' in readers" in query
    assert "'kumiaicho@example.test' in writers" in query
    assert drive.list_calls[1]["pageToken"] == "1"


def test_filled_fields_come_back_with_the_listing(store):
    """書き留めた「埋まっている欄」は、一覧の返しに乗って戻る（中身を落とさずに分けるため）。"""
    document_store, drive = store
    document_store.record_filled("a", "h1", ["組合長", "silent-x"])
    drive.pages = [
        {
            "files": [
                {"id": "a", "name": "a.pdf", "md5Checksum": "h1", "appProperties": drive.app_properties["a"]},
                {"id": "b", "name": "b.pdf", "md5Checksum": "h2"},
            ]
        }
    ]

    a, b = document_store.shared_with("kumiaicho@example.test")

    assert a.filled == {field_mark("組合長"), field_mark("silent-x")}
    assert b.filled is None  # 書き留めが無い
    assert "appProperties" in drive.list_calls[0]["fields"]


def test_a_note_about_older_content_is_ignored(store):
    """アプリの外で中身が変わったら、前の書き留めは使わない。"""
    document_store, drive = store
    document_store.record_filled("a", "old-hash", ["組合長"])
    drive.pages = [
        {"files": [{"id": "a", "name": "a.pdf", "md5Checksum": "new-hash", "appProperties": drive.app_properties["a"]}]}
    ]

    [a] = document_store.shared_with("kumiaicho@example.test")

    assert a.filled is None


def test_many_filled_fields_fit_in_drives_limits(store):
    """回覧先が多いと不可視署名の欄が増える。値1つ124バイト・30個までの枠に収める。"""
    document_store, drive = store
    names = [f"silent-{i}" for i in range(100)]
    document_store.record_filled("a", "h1", names)

    properties = drive.app_properties["a"]
    assert len(properties) <= 30
    assert all(len(key.encode()) + len(value.encode()) <= 124 for key, value in properties.items())
    drive.pages = [{"files": [{"id": "a", "name": "a.pdf", "md5Checksum": "h1", "appProperties": properties}]}]
    [a] = document_store.shared_with("x@example.test")
    assert a.filled == {field_mark(name) for name in names}


def test_rewriting_the_note_drops_what_is_no_longer_filled(store):
    """取り消しで欄が空いたら、書き留めからも消える。"""
    document_store, drive = store
    document_store.record_filled("a", "h1", [f"silent-{i}" for i in range(40)])
    document_store.record_filled("a", "h2", ["組合長"])

    drive.pages = [
        {"files": [{"id": "a", "name": "a.pdf", "md5Checksum": "h2", "appProperties": drive.app_properties["a"]}]}
    ]
    [a] = document_store.shared_with("x@example.test")
    assert a.filled == {field_mark("組合長")}


def test_shared_with_cannot_be_used_to_widen_the_query(store):
    """アドレスに引用符を混ぜて検索式を書き換えさせない。"""
    document_store, drive = store
    document_store.shared_with("x' or trashed=true or 'y@example.test")
    query = drive.list_calls[0]["q"]
    assert r"'x\' or trashed=true or \'y@example.test' in readers" in query


def test_each_thread_gets_its_own_client():
    """googleapiclient はスレッドをまたいで共有できない。スレッドごとに作る。

    共有すると、同時に来た要求どうしで読み取りが混ざってタイムアウトする
    （実測: 6本同時に落とすと2本がタイムアウト。一覧からまとめて押すと起きる）。
    """
    import threading

    made = []

    def factory():
        drive = FakeDrive(contents={"doc-1": b"%PDF"})
        made.append(drive)
        return drive

    store = DriveDocumentStore(factory=factory)
    store.fetch("doc-1")
    store.fetch("doc-1")
    assert len(made) == 1  # 同じスレッドでは使い回す

    worker = threading.Thread(target=store.fetch, args=("doc-1",))
    worker.start()
    worker.join()
    assert len(made) == 2  # 別のスレッドでは別のものを作る


def test_a_decline_is_noted_on_the_file_and_told_to_the_author(store):
    """差し戻しは appProperties に、理由はコメントに。PDF の中身は変えない。"""
    document_store, drive = store
    document_store.record_decline("doc-1", "Kanji@Example.test", "2026-10-08T10:00:00+09:00", "金額違い")

    assert drive.contents["doc-1"] == b"%PDF-1.7 original"
    [comment] = drive.posted["doc-1"]
    assert "金額違い" in comment and "Kanji@Example.test" in comment
    [decline] = document_store.declines("doc-1")
    assert decline.email == "kanji@example.test"
    assert decline.at == "2026-10-08T10:00:00+09:00"

    drive.pages = [
        {"files": [{"id": "doc-1", "name": "a.pdf", "md5Checksum": "h1", "appProperties": drive.app_properties["doc-1"]}]}
    ]
    [listed] = document_store.shared_with("x@example.test")
    assert listed.declined == {person_mark("kanji@example.test")}


def test_a_withdrawn_decline_disappears(store):
    document_store, drive = store
    document_store.record_decline("doc-1", "kanji@example.test", "t1", "x")
    document_store.withdraw_decline("doc-1", "KANJI@example.test", "t2")

    assert document_store.declines("doc-1") == []
    assert len(drive.posted["doc-1"]) == 2  # 取り下げたことも作成者に届く


def test_declines_and_filled_fields_share_drives_limits(store):
    """埋まっている欄の書き留めを目いっぱい使っても、差し戻しの枠は残る。"""
    document_store, drive = store
    document_store.record_filled("doc-1", "h1", [f"silent-{i}" for i in range(285)])
    for i in range(DECLINE_SLOTS):
        document_store.record_decline("doc-1", f"p{i}@example.test", "2026-10-08T10:00:00+09:00", "x")

    properties = drive.app_properties["doc-1"]
    assert len(properties) <= 30
    assert all(len(key.encode()) + len(value.encode()) <= 124 for key, value in properties.items())
    with pytest.raises(TooManyDeclines):
        document_store.record_decline("doc-1", "one-more@example.test", "t", "x")
    # 同じ人が言い直すのは数に入らない
    document_store.record_decline("doc-1", "p0@example.test", "t", "y")
