"""Google アカウントでのログイン（OpenID Connect）。

署名者に求めるのは `openid` と `email` だけ。Drive のスコープは要求しない。
これが崩れると、未審査アプリの警告画面を無料 Gmail の署名者に見せることになり、
導入できる組織が激減する（docs/DESIGN.md）。

`profile` も要求する。ID トークンに `picture` が乗り、アカウントのアイコンを印影に使えるため。
非センシティブなので未審査アプリの警告画面は増えない。アイコンが要らない組織は `scopes` で外せる。

アプリが信じるのは「Google が検証済みだと言っているメールアドレス」だけで、
そこから先（誰が押印枠を持つか）は署名者名簿が決める。

別のオリジンの画面（組織の業務アプリなど）から一覧・署名を使わせるときは、
`accept_bearer=True` にすると `Authorization: Bearer <ID トークン>` でも本人を確かめる。
受け取るのは **このアプリの OAuth クライアント宛て**（aud）に Google が発行した ID トークンだけ。
相手の画面は Google Identity Services でこのクライアント ID のトークンを取る
（その画面のオリジンを、OAuth クライアントの「承認済みの JavaScript 生成元」に足しておく）。
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets as secrets_module
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse
from itsdangerous import BadSignature, URLSafeTimedSerializer

logger = logging.getLogger(__name__)

AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"

# profile を含めるのは、アカウントのアイコンを印影の既定にしているため。
# 非センシティブなので未審査アプリの警告画面は増えない
BASE_SCOPES = ("openid", "email", "profile")
SESSION_COOKIE = "signer"
FLOW_COOKIE = "oauth_flow"
SESSION_MAX_AGE = 12 * 60 * 60  # 半日。回覧1件を押すには十分で、共有端末に残り続けない長さ
FLOW_MAX_AGE = 10 * 60
# Bearer の ID トークンを確かめた結果を覚えておく件数。1画面で何本も要求が来るので、
# 毎回 Google の公開鍵で検証し直さない（期限が来たら捨てる）
BEARER_CACHE_SIZE = 256


@dataclass(frozen=True)
class ClientSecrets:
    client_id: str
    client_secret: str

    @staticmethod
    def load(path: Path | str) -> "ClientSecrets":
        """Google Cloud コンソールが吐く JSON をそのまま読む。

        コンソールの「JSON をダウンロード」で落ちるファイルを想定していて、
        中身を人が写し替える必要はない（写し間違いも、どこかに貼り付ける事故も起きない）。
        """
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        section = data.get("web") or data.get("installed") or data
        try:
            return ClientSecrets(section["client_id"], section["client_secret"])
        except KeyError as exc:
            raise ValueError(f"client_id / client_secret が見つからない: {path}") from exc


def _exchange_code(
    *, code: str, code_verifier: str, redirect_uri: str, client: ClientSecrets
) -> dict:
    import requests

    response = requests.post(
        TOKEN_ENDPOINT,
        data={
            "code": code,
            "client_id": client.client_id,
            "client_secret": client.client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
            "code_verifier": code_verifier,
        },
        timeout=10,
    )
    response.raise_for_status()
    return response.json()


# 許容する時計のずれ。0 だと、端末の時計が1秒遅れているだけで
# 「Token used too early」でログインできない（実機で踏んだ）
CLOCK_SKEW_SECONDS = 30


def _verify_id_token(token: str, client_id: str) -> dict:
    from google.auth.transport import requests as google_requests
    from google.oauth2 import id_token as google_id_token

    return google_id_token.verify_oauth2_token(
        token,
        google_requests.Request(),
        client_id,
        clock_skew_in_seconds=CLOCK_SKEW_SECONDS,
    )


class GoogleIdentityProvider:
    """OIDC のログイン一式。`router` を app に載せると /login と /oauth2/callback が生える。

    exchange_code と verify_id_token は差し替えられる。テストで Google に出ないため。
    """

    def __init__(
        self,
        client: ClientSecrets,
        *,
        redirect_uri: str,
        session_secret: bytes | str,
        scopes: tuple[str, ...] = BASE_SCOPES,
        cookie_secure: bool = True,
        accept_bearer: bool = False,
        exchange_code=_exchange_code,
        verify_id_token=_verify_id_token,
    ):
        self.client = client
        self.redirect_uri = redirect_uri
        self.scopes = scopes
        self.cookie_secure = cookie_secure
        self.accept_bearer = accept_bearer
        self._bearer_cache: dict[str, tuple[float, dict | None]] = {}
        self._bearer_lock = threading.Lock()
        self._exchange_code = exchange_code
        self._verify_id_token = verify_id_token
        self._sessions = URLSafeTimedSerializer(session_secret, salt="signer-session")
        self._flows = URLSafeTimedSerializer(session_secret, salt="oauth-flow")
        self.router = self._build_router()

    # --- アプリから見える面 ------------------------------------------------

    def verified_email(self, request: Request) -> str | None:
        session = self._session(request) or self._bearer(request)
        return session.get("email") if session else None

    def picture_url(self, request: Request) -> str | None:
        """アイコンの URL。`profile` スコープを要求していなければ常に None。"""
        session = self._session(request) or self._bearer(request)
        return session.get("picture") if session else None

    def _session(self, request: Request) -> dict | None:
        raw = request.cookies.get(SESSION_COOKIE)
        if not raw:
            return None
        try:
            return self._sessions.loads(raw, max_age=SESSION_MAX_AGE)
        except BadSignature:
            return None  # 期限切れか改竄。未ログインとして扱う

    def _bearer(self, request: Request) -> dict | None:
        """`Authorization: Bearer <ID トークン>` の本人。受け付けない設定・無効なトークンなら None。

        ⚠確かめるのはログインのときと同じこと（署名・発行者・宛先・期限・確認済みのメール）。
        宛先（aud）はこのアプリの OAuth クライアントに限る。他のアプリ宛てのトークンを
        持ち込まれても、それで本人とはみなさない。
        """
        if not self.accept_bearer:
            return None
        header = request.headers.get("authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            return None
        token = token.strip()
        key = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = time.time()
        with self._bearer_lock:
            cached = self._bearer_cache.get(key)
        if cached and cached[0] > now:
            return cached[1]

        session = None
        expires = now + 60  # 無効だったトークンも少しのあいだ覚えて、検証を繰り返させない
        try:
            claims = self._verify_id_token(token, self.client.client_id)
            if claims.get("email") and claims.get("email_verified"):
                session = {"email": claims["email"]}
                if claims.get("picture"):
                    session["picture"] = claims["picture"]
                expires = float(claims.get("exp", now + 300))
        except Exception:
            logger.info("Bearer の ID トークンを受け付けなかった", exc_info=True)

        with self._bearer_lock:
            if len(self._bearer_cache) >= BEARER_CACHE_SIZE:
                for old in [k for k, (until, _) in self._bearer_cache.items() if until <= now] or [
                    next(iter(self._bearer_cache))
                ]:
                    self._bearer_cache.pop(old, None)
            self._bearer_cache[key] = (expires, session)
        return session

    # --- ログインの経路 ----------------------------------------------------

    def _build_router(self) -> APIRouter:
        router = APIRouter()

        @router.get("/login")
        def login(request: Request, next: str = "/") -> RedirectResponse:
            verifier = secrets_module.token_urlsafe(64)
            nonce = secrets_module.token_urlsafe(16)
            challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
                .decode("ascii")
                .rstrip("=")
            )
            # 戻り先は自分のサイト内に限る。外部 URL を書かれると踏み台になる
            destination = next if next.startswith("/") and not next.startswith("//") else "/"
            state = self._flows.dumps(
                {"verifier": verifier, "nonce": nonce, "next": destination}
            )

            query = urlencode(
                {
                    "client_id": self.client.client_id,
                    "redirect_uri": self.redirect_uri,
                    "response_type": "code",
                    "scope": " ".join(self.scopes),
                    "state": state,
                    "nonce": nonce,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "prompt": "select_account",
                }
            )
            response = RedirectResponse(f"{AUTH_ENDPOINT}?{query}", status_code=303)
            self._set_cookie(response, FLOW_COOKIE, state, FLOW_MAX_AGE)
            return response

        @router.get("/oauth2/callback")
        def callback(request: Request, code: str = "", state: str = "") -> RedirectResponse:
            # state はクッキーと突き合わせる。認可レスポンスの差し込みを防ぐ
            if not code or not state or state != request.cookies.get(FLOW_COOKIE):
                raise HTTPException(status_code=403, detail="ログインをやり直してください")
            try:
                flow = self._flows.loads(state, max_age=FLOW_MAX_AGE)
            except BadSignature:
                raise HTTPException(status_code=403, detail="ログインをやり直してください")

            try:
                tokens = self._exchange_code(
                    code=code,
                    code_verifier=flow["verifier"],
                    redirect_uri=self.redirect_uri,
                    client=self.client,
                )
                claims = self._verify_id_token(tokens["id_token"], self.client.client_id)
            except Exception:
                # 失敗の中身は署名者に見せない。原因はログに残す
                logger.exception("トークンの取得・検証に失敗した")
                raise HTTPException(status_code=403, detail="ログインをやり直してください")

            if claims.get("nonce") != flow["nonce"]:
                raise HTTPException(status_code=403, detail="ログインをやり直してください")
            # 確認できていないメールアドレスは本人性の根拠にならない
            if not claims.get("email") or not claims.get("email_verified"):
                raise HTTPException(status_code=403, detail="確認済みのメールアドレスがありません")

            session = {"email": claims["email"]}
            if claims.get("picture"):
                session["picture"] = claims["picture"]

            response = RedirectResponse(flow["next"], status_code=303)
            self._set_cookie(response, SESSION_COOKIE, self._sessions.dumps(session), SESSION_MAX_AGE)
            response.delete_cookie(FLOW_COOKIE)
            return response

        @router.get("/logout")
        def logout() -> RedirectResponse:
            response = RedirectResponse("/", status_code=303)
            response.delete_cookie(SESSION_COOKIE)
            return response

        return router

    def _set_cookie(self, response: RedirectResponse, name: str, value: str, max_age: int) -> None:
        response.set_cookie(
            name,
            value,
            max_age=max_age,
            httponly=True,
            samesite="lax",
            secure=self.cookie_secure,
        )
