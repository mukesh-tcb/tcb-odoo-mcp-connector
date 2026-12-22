"""OAuth 2.1 authorization server, built on Authlib.

Design choices (OAuth 2.1 / MCP auth):
- Authorization-code grant with **PKCE required** (``CodeChallenge(required=True)``).
- Public clients allowed (``token_endpoint_auth_method='none'``) because an AI
  client such as claude.ai registers dynamically and cannot keep a secret; PKCE
  is what protects the code exchange.
- Refresh-token grant with rotation (the old refresh token is revoked when a new
  one is issued).
- Short-lived access tokens (``access_token_ttl``).

The server is built fresh per request and bound to that request's DB session, so
there is no shared mutable auth state between requests.

Residual risk (documented, not hidden): access/refresh tokens are stored in the
AS database in the clear (Authlib's SQLAlchemy token model). They are
short-lived and revocable, and the database is access-controlled, but a DB
compromise would expose live tokens until they expire or are revoked. A later
hardening step is to store only token hashes.
"""

import secrets
import time

from authlib.integrations.sqla_oauth2 import (
    create_query_client_func,
    create_revocation_endpoint,
    create_save_token_func,
)
from authlib.oauth2.rfc6749 import (
    AuthorizationServer as _AuthorizationServer,
)
from authlib.oauth2.rfc6749 import (
    JsonRequest,
    OAuth2Request,
)
from authlib.oauth2.rfc6749 import (
    grants as _grants,
)
from authlib.oauth2.rfc6749.requests import BasicOAuth2Payload
from authlib.oauth2.rfc6750 import BearerToken
from authlib.oauth2.rfc7636 import CodeChallenge
from sqlalchemy.orm import Session
from starlette.requests import Request
from starlette.responses import Response

from .models import AppUser, OAuth2AuthorizationCode, OAuth2Client, OAuth2Token
from .settings import get_settings


class _RequiredPKCE(CodeChallenge):
    """PKCE is mandatory for every authorization request (OAuth 2.1)."""

    def is_code_challenge_required(self, request=None):
        return True


class _AuthorizationCodeGrant(_grants.AuthorizationCodeGrant):
    # Allow public PKCE clients ('none') as well as confidential POST auth.
    TOKEN_ENDPOINT_AUTH_METHODS = ["none", "client_secret_post"]

    def save_authorization_code(self, code, request):
        s: Session = self.server.db_session
        payload = request.payload.data
        item = OAuth2AuthorizationCode(
            code=code,
            client_id=request.client.client_id,
            redirect_uri=payload.get("redirect_uri", ""),
            scope=payload.get("scope", ""),
            user_id=request.user.get_user_id(),
            code_challenge=payload.get("code_challenge"),
            code_challenge_method=payload.get("code_challenge_method"),
        )
        s.add(item)
        s.flush()
        return item

    def query_authorization_code(self, code, client):
        s: Session = self.server.db_session
        item = (
            s.query(OAuth2AuthorizationCode)
            .filter_by(code=code, client_id=client.client_id)
            .first()
        )
        if item and not item.is_expired():
            return item

    def delete_authorization_code(self, authorization_code):
        s: Session = self.server.db_session
        s.delete(authorization_code)
        s.flush()

    def authenticate_user(self, authorization_code):
        s: Session = self.server.db_session
        return s.query(AppUser).filter_by(id=authorization_code.user_id, is_active=True).first()


class _RefreshTokenGrant(_grants.RefreshTokenGrant):
    TOKEN_ENDPOINT_AUTH_METHODS = ["none", "client_secret_post"]
    # Rotate: issuing a new token revokes the one just used.
    INCLUDE_NEW_REFRESH_TOKEN = True

    def authenticate_refresh_token(self, refresh_token):
        s: Session = self.server.db_session
        item = s.query(OAuth2Token).filter_by(refresh_token=refresh_token).first()
        if item and item.is_refresh_token_active():
            return item

    def authenticate_user(self, credential):
        s: Session = self.server.db_session
        return s.query(AppUser).filter_by(id=credential.user_id, is_active=True).first()

    def revoke_old_credential(self, credential):
        s: Session = self.server.db_session
        credential.access_token_revoked_at = int(time.time())
        credential.refresh_token_revoked_at = int(time.time())
        s.add(credential)
        s.flush()


class StarletteAuthorizationServer(_AuthorizationServer):
    """Binds Authlib's framework-agnostic server to Starlette requests."""

    def __init__(self, session: Session):
        super().__init__(scopes_supported=["odoo"])
        self.db_session = session
        self.query_client = create_query_client_func(session, OAuth2Client)
        self.save_token = create_save_token_func(session, OAuth2Token)

        ttl = get_settings().access_token_ttl

        def _gen(*args, **kwargs) -> str:
            return secrets.token_urlsafe(48)

        self.register_token_generator(
            "default",
            BearerToken(
                access_token_generator=_gen,
                refresh_token_generator=_gen,
                expires_generator=ttl,
            ),
        )
        self.register_grant(_AuthorizationCodeGrant, [_RequiredPKCE()])
        self.register_grant(_RefreshTokenGrant)
        self.register_endpoint(create_revocation_endpoint(session, OAuth2Token))

    # --- framework integration hooks ---

    def create_oauth2_request(self, request):
        # ``request`` is already an OAuth2Request we build in the route.
        return request

    def create_json_request(self, request):
        return request

    def handle_response(self, status, body, headers):
        hdrs = dict(headers or [])
        if isinstance(body, (dict, list)):
            import json

            return Response(
                json.dumps(body), status_code=status, headers=hdrs, media_type="application/json"
            )
        return Response(body or "", status_code=status, headers=hdrs)

    def send_signal(self, name, *args, **kwargs):
        return None


class _StarletteOAuth2Request(OAuth2Request):
    """OAuth2Request that exposes query args and form body to Authlib grants."""

    def __init__(self, method, uri, headers, args, form):
        super().__init__(method, uri, headers=headers)
        self._args = dict(args)
        self._form = dict(form)
        self.payload = BasicOAuth2Payload({**self._args, **self._form})

    @property
    def args(self):
        return self._args

    @property
    def form(self):
        return self._form


async def build_oauth2_request(request: Request) -> OAuth2Request:
    """Build an Authlib OAuth2Request (query + form) from a Starlette request."""
    args = dict(request.query_params)
    form = {}
    if request.method == "POST":
        form = {k: v for k, v in (await request.form()).items()}
    return _StarletteOAuth2Request(
        request.method, str(request.url), dict(request.headers), args, form
    )


async def build_json_request(request: Request) -> JsonRequest:
    body = await request.body()
    req = JsonRequest(request.method, str(request.url), headers=dict(request.headers))

    class _Payload:
        @property
        def data(self):
            import json

            try:
                return json.loads(body or b"{}")
            except Exception:
                return None

    req.payload = _Payload()
    return req
