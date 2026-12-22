"""OAuth 2.1 HTTP endpoints and discovery documents.

Routes:
- GET  /.well-known/oauth-authorization-server   (RFC 8414 metadata)
- GET  /.well-known/oauth-protected-resource      (RFC 9728, used by MCP clients)
- POST /oauth/register                            (RFC 7591 dynamic registration)
- GET  /oauth/authorize                           (login-gated, auto-consent)
- POST /oauth/token
- POST /oauth/revoke
"""

import secrets
import time

from authlib.oauth2 import OAuth2Error
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse

from . import audit
from .db import session_scope
from .models import AppUser, OAuth2Client
from .oauth_server import (
    StarletteAuthorizationServer,
    build_json_request,
    build_oauth2_request,
)
from .settings import get_settings


def _issuer() -> str:
    return get_settings().issuer.rstrip("/")


async def authorization_server_metadata(request: Request) -> JSONResponse:
    iss = _issuer()
    return JSONResponse(
        {
            "issuer": iss,
            "authorization_endpoint": f"{iss}/oauth/authorize",
            "token_endpoint": f"{iss}/oauth/token",
            "registration_endpoint": f"{iss}/oauth/register",
            "revocation_endpoint": f"{iss}/oauth/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
            "scopes_supported": ["odoo"],
        }
    )


async def protected_resource_metadata(request: Request) -> JSONResponse:
    iss = _issuer()
    return JSONResponse(
        {
            "resource": f"{iss}/mcp",
            "authorization_servers": [iss],
            "scopes_supported": ["odoo"],
        }
    )


async def register(request: Request) -> JSONResponse:
    """Dynamic client registration (RFC 7591) for public PKCE clients."""
    jreq = await build_json_request(request)
    meta = jreq.payload.data
    if not isinstance(meta, dict):
        return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)

    redirect_uris = meta.get("redirect_uris") or []
    if not isinstance(redirect_uris, list) or not all(isinstance(u, str) for u in redirect_uris):
        return JSONResponse(
            {"error": "invalid_redirect_uri", "error_description": "redirect_uris required"},
            status_code=400,
        )

    client_id = secrets.token_urlsafe(24)
    with session_scope() as s:
        client = OAuth2Client(client_id=client_id, client_id_issued_at=int(time.time()))
        client.set_client_metadata(
            {
                "client_name": meta.get("client_name", "MCP client"),
                "redirect_uris": redirect_uris,
                "token_endpoint_auth_method": "none",  # public client, PKCE-protected
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "scope": "odoo",
            }
        )
        s.add(client)
        audit.record(s, "oauth.client_registered", client_ip=request.client.host if request.client else None,
                     detail={"client_id": client_id, "redirect_uris": redirect_uris})

    return JSONResponse(
        {
            "client_id": client_id,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "redirect_uris": redirect_uris,
            "scope": "odoo",
        },
        status_code=201,
    )


async def authorize(request: Request):
    """Authorization endpoint. Requires an onboarding login session."""
    uid = request.session.get("uid")
    if not uid:
        # Send the user to log in, then back to this exact authorize URL.
        nxt = str(request.url)
        return RedirectResponse(url=f"/login?next={_quote(nxt)}", status_code=302)

    with session_scope() as s:
        user = s.query(AppUser).filter_by(id=uid, is_active=True).one_or_none()
        if user is None:
            request.session.clear()
            return RedirectResponse(url="/login", status_code=302)

        server = StarletteAuthorizationServer(s)
        req = await build_oauth2_request(request)
        try:
            grant = server.get_consent_grant(request=req, end_user=user)
        except OAuth2Error as error:
            return server.handle_error_response(req, error)

        # The connector is the user's own data; consent is implicit here.
        audit.record(s, "oauth.authorized", user_id=user.id,
                     client_ip=request.client.host if request.client else None,
                     detail={"client_id": req.payload.data.get("client_id")})
        return server.create_authorization_response(request=req, grant_user=user, grant=grant)


async def issue_token(request: Request):
    with session_scope() as s:
        server = StarletteAuthorizationServer(s)
        req = await build_oauth2_request(request)
        return server.create_token_response(request=req)


async def revoke(request: Request):
    with session_scope() as s:
        server = StarletteAuthorizationServer(s)
        req = await build_oauth2_request(request)
        return server.create_endpoint_response("revocation", request=req)


def _quote(s: str) -> str:
    from urllib.parse import quote

    return quote(s, safe="")
