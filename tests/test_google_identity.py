"""Google ログイン（OIDC）。

Google には出ない。トークン交換と ID トークン検証を差し替えて、
アプリ側の判断（何を信じて何を弾くか）だけを見る。
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from drive_qr_sign.google_identity import (
    SESSION_COOKIE,
    ClientSecrets,
    GoogleIdentityProvider,
)

CLIENT = ClientSecrets("client-id.apps.googleusercontent.com", "client-secret")
REDIRECT = "http://localhost:8765/oauth2/callback"


def make_provider(claims: dict, **kwargs) -> GoogleIdentityProvider:
    """指定のクレームを返す Google の代わりを差し込んだ provider。"""
    captured: dict = {}

    def exchange(*, code, code_verifier, redirect_uri, client):
        captured["code"] = code
        captured["verifier"] = code_verifier
        return {"id_token": "dummy"}

    def verify(token, client_id):
        # nonce は認可リクエストで送ったものが返る、という Google のふるまいを再現する
        return {**claims, "nonce": claims.get("nonce", captured.get("nonce"))}

    provider = GoogleIdentityProvider(
        CLIENT,
        redirect_uri=REDIRECT,
        session_secret="test-session-secret",
        cookie_secure=False,
        exchange_code=exchange,
        verify_id_token=verify,
        **kwargs,
    )
    provider._captured = captured  # テストから覗く用
    return provider


def client_for(provider: GoogleIdentityProvider) -> TestClient:
    app = FastAPI()
    app.include_router(provider.router)
    return TestClient(app, follow_redirects=False)


def start_login(client: TestClient, provider: GoogleIdentityProvider, next_url: str = "/s/abc"):
    """/login を叩き、Google へ飛ばされる URL のクエリを返す。"""
    response = client.get("/login", params={"next": next_url})
    query = parse_qs(urlparse(response.headers["location"]).query)
    provider._captured["nonce"] = query["nonce"][0]
    return response, query


def test_login_redirects_to_google_with_pkce_and_nonce():
    provider = make_provider({})
    client = client_for(provider)
    response, query = start_login(client, provider)

    assert response.status_code == 303
    assert response.headers["location"].startswith("https://accounts.google.com/")
    assert query["client_id"] == [CLIENT.client_id]
    assert query["code_challenge_method"] == ["S256"]
    assert query["code_challenge"] and query["nonce"] and query["state"]


def test_drive_scopes_are_never_requested():
    """Drive スコープを要求しないことが、この設計の要（docs/DESIGN.md）。

    profile は含む。アカウントのアイコンを印影の既定にしているため（非センシティブ）。
    """
    provider = make_provider({})
    _, query = start_login(client_for(provider), provider)
    assert query["scope"] == ["openid email profile"]
    assert "drive" not in query["scope"][0]


def test_icon_can_be_turned_off_by_dropping_profile():
    provider = make_provider({}, scopes=("openid", "email"))
    _, query = start_login(client_for(provider), provider)
    assert query["scope"] == ["openid email"]


def test_successful_login_sets_the_session():
    provider = make_provider({"email": "signer@example.test", "email_verified": True})
    client = client_for(provider)
    _, query = start_login(client, provider, next_url="/s/abc?m=xyz")

    response = client.get("/oauth2/callback", params={"code": "auth-code", "state": query["state"][0]})

    assert response.status_code == 303
    assert response.headers["location"] == "/s/abc?m=xyz"  # 元の署名ページへ戻る
    assert SESSION_COOKIE in response.cookies
    assert provider._captured["code"] == "auth-code"


def test_unverified_email_is_refused():
    """email_verified が false のアカウントを本人性の根拠にしない。"""
    provider = make_provider({"email": "signer@example.test", "email_verified": False})
    client = client_for(provider)
    _, query = start_login(client, provider)

    response = client.get("/oauth2/callback", params={"code": "c", "state": query["state"][0]})
    assert response.status_code == 403


def test_mismatched_nonce_is_refused():
    """他所で取られた ID トークンを持ち込まれても通さない。"""
    provider = make_provider(
        {"email": "signer@example.test", "email_verified": True, "nonce": "別のログインのnonce"}
    )
    client = client_for(provider)
    _, query = start_login(client, provider)

    response = client.get("/oauth2/callback", params={"code": "c", "state": query["state"][0]})
    assert response.status_code == 403


def test_state_must_match_the_cookie():
    """勝手に組み立てた認可レスポンスを投げ込まれても通さない。"""
    provider = make_provider({"email": "signer@example.test", "email_verified": True})
    client = client_for(provider)
    _, query = start_login(client, provider)
    client.cookies.clear()  # 別のブラウザから叩かれた状況

    response = client.get("/oauth2/callback", params={"code": "c", "state": query["state"][0]})
    assert response.status_code == 403


def test_external_next_url_is_ignored():
    """戻り先に外部 URL を書かれても、自分のサイト内に丸める。"""
    provider = make_provider({"email": "signer@example.test", "email_verified": True})
    client = client_for(provider)
    _, query = start_login(client, provider, next_url="https://phishing.example/steal")

    response = client.get("/oauth2/callback", params={"code": "c", "state": query["state"][0]})
    assert response.headers["location"] == "/"


def test_session_survives_and_carries_the_picture():
    provider = make_provider(
        {
            "email": "signer@example.test",
            "email_verified": True,
            "picture": "https://lh3.googleusercontent.com/a/xyz",
        }
    )
    client = client_for(provider)
    _, query = start_login(client, provider)
    client.get("/oauth2/callback", params={"code": "c", "state": query["state"][0]})

    app = FastAPI()
    app.include_router(provider.router)

    @app.get("/whoami")
    def whoami(request: Request):
        return {"email": provider.verified_email(request), "picture": provider.picture_url(request)}

    probe = TestClient(app)
    probe.cookies.set(SESSION_COOKIE, client.cookies[SESSION_COOKIE])
    body = probe.get("/whoami").json()
    assert body["email"] == "signer@example.test"
    assert body["picture"].startswith("https://lh3.googleusercontent.com/")


def test_tampered_session_cookie_is_ignored():
    provider = make_provider({})
    app = FastAPI()

    @app.get("/whoami")
    def whoami(request: Request):
        return {"email": provider.verified_email(request)}

    probe = TestClient(app)
    probe.cookies.set(SESSION_COOKIE, "eyJlbWFpbCI6ICJib3NzQGV4YW1wbGUudGVzdCJ9.fake.signature")
    assert probe.get("/whoami").json() == {"email": None}


def test_id_token_verification_tolerates_clock_skew(monkeypatch):
    """端末の時計が数秒ずれているだけでログインできない、を防ぐ。

    実機で踏んだ: 1秒遅れているPCで「Token used too early」になった。
    """
    from google.oauth2 import id_token as google_id_token

    from drive_qr_sign import google_identity

    captured = {}

    def fake_verify(token, request, audience, **kwargs):
        captured.update(kwargs)
        return {"email": "a@example.test", "email_verified": True}

    monkeypatch.setattr(google_id_token, "verify_oauth2_token", fake_verify)
    google_identity._verify_id_token("token", "client-id")

    assert captured.get("clock_skew_in_seconds", 0) >= 5


def test_client_secrets_are_read_from_the_console_json(tmp_path):
    path = tmp_path / "client.json"
    path.write_text(
        '{"web": {"client_id": "abc.apps.googleusercontent.com", "client_secret": "s3cret",'
        ' "redirect_uris": ["http://localhost:8765/oauth2/callback"]}}',
        encoding="utf-8",
    )
    secrets = ClientSecrets.load(path)
    assert secrets.client_id == "abc.apps.googleusercontent.com"
    assert secrets.client_secret == "s3cret"


def test_client_secrets_rejects_a_file_without_credentials(tmp_path):
    path = tmp_path / "wrong.json"
    path.write_text('{"note": "これは違うファイル"}', encoding="utf-8")
    with pytest.raises(ValueError):
        ClientSecrets.load(path)


# --- 別のオリジンの画面から（Bearer の ID トークン） --------------------------------


def _whoami_client(provider: GoogleIdentityProvider) -> TestClient:
    app = FastAPI()

    @app.get("/whoami")
    def whoami(request: Request):
        return {"email": provider.verified_email(request), "picture": provider.picture_url(request)}

    return TestClient(app)


def test_bearer_is_ignored_unless_turned_on():
    """既定では受け付けない。入れたい組織だけが API_ORIGINS で開ける。"""
    provider = make_provider({"email": "signer@example.test", "email_verified": True})
    client = _whoami_client(provider)
    response = client.get("/whoami", headers={"Authorization": "Bearer some-id-token"})
    assert response.json()["email"] is None


def test_bearer_id_token_identifies_the_signer():
    provider = make_provider(
        {"email": "signer@example.test", "email_verified": True, "picture": "https://lh3.googleusercontent.com/a", "exp": 9_999_999_999},
        accept_bearer=True,
    )
    client = _whoami_client(provider)
    response = client.get("/whoami", headers={"Authorization": "Bearer some-id-token"})
    assert response.json() == {"email": "signer@example.test", "picture": "https://lh3.googleusercontent.com/a"}


def test_bearer_token_must_be_for_this_client():
    """宛先（aud）の確認は検証関数に、このアプリのクライアント ID を渡して任せる。"""
    seen = []

    def verify(token, client_id):
        seen.append(client_id)
        raise ValueError("Token has wrong audience")

    provider = GoogleIdentityProvider(
        CLIENT, redirect_uri=REDIRECT, session_secret="s", cookie_secure=False,
        accept_bearer=True, verify_id_token=verify,
    )
    client = _whoami_client(provider)
    assert client.get("/whoami", headers={"Authorization": "Bearer other-apps-token"}).json()["email"] is None
    assert seen == [CLIENT.client_id]


def test_bearer_with_unverified_email_is_refused():
    provider = make_provider({"email": "signer@example.test", "email_verified": False}, accept_bearer=True)
    client = _whoami_client(provider)
    assert client.get("/whoami", headers={"Authorization": "Bearer t"}).json()["email"] is None


def test_bearer_token_is_verified_once_while_it_is_valid():
    """1画面で何本も要求が来る。同じトークンを毎回 Google の鍵で検証し直さない。"""
    calls = []

    def verify(token, client_id):
        calls.append(token)
        return {"email": "signer@example.test", "email_verified": True, "exp": 9_999_999_999}

    provider = GoogleIdentityProvider(
        CLIENT, redirect_uri=REDIRECT, session_secret="s", cookie_secure=False,
        accept_bearer=True, verify_id_token=verify,
    )
    client = _whoami_client(provider)
    for _ in range(3):
        assert client.get("/whoami", headers={"Authorization": "Bearer t"}).json()["email"] == "signer@example.test"
    assert calls == ["t"]


def test_session_cookie_still_wins_over_bearer():
    """同じオリジンの画面（クッキーのログイン）はこれまでどおり。"""
    provider = make_provider({"email": "cookie@example.test", "email_verified": True}, accept_bearer=True)
    client = client_for(provider)
    _, query = start_login(client, provider)
    client.get("/oauth2/callback", params={"code": "c", "state": query["state"][0]})
    app = client.app

    @app.get("/whoami")
    def whoami(request: Request):
        return {"email": provider.verified_email(request)}

    assert client.get("/whoami", headers={"Authorization": "Bearer t"}).json()["email"] == "cookie@example.test"
