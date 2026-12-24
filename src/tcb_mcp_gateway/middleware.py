"""Tenant resolution for MCP requests.

A pure-ASGI middleware (not BaseHTTPMiddleware) so the contextvar set by
``use_connection`` propagates into the MCP app, which runs in the same task.

For every MCP HTTP request it:
1. reads the Bearer access token and validates it against the OAuth token store,
2. resolves the token's user and looks up that user's Odoo connection,
3. enforces the per-tenant off-switch and a per-tenant rate limit,
4. wraps the downstream MCP call in ``use_connection(conn)`` so every tool in
   that request talks only to that tenant's Odoo,
5. writes an audit row.

The decrypted API key lives only inside this request and is never logged or
returned.
"""

import json

from tcb_odoo_mcp.credentials import use_tenant

from . import audit, vault
from .db import session_scope
from .models import OAuth2Token
from .ratelimit import RateLimiter
from .settings import get_settings


class TenantMiddleware:
    def __init__(self, app):
        self.app = app
        self._rl = RateLimiter(get_settings().rate_limit_per_min)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            # lifespan / websocket pass straight through
            return await self.app(scope, receive, send)

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        client_ip = scope.get("client", (None,))[0]
        auth = headers.get(b"authorization", b"").decode("latin-1")
        token_str = auth[7:].strip() if auth[:7].lower() == "bearer " else ""

        if not token_str:
            return await self._challenge(send, "missing_token")

        with session_scope() as s:
            tok = s.query(OAuth2Token).filter_by(access_token=token_str).first()
            if tok is None or tok.is_expired() or tok.is_revoked():
                audit.record(s, "mcp.auth_rejected", client_ip=client_ip,
                             detail={"reason": "invalid_or_expired_token"})
                return await self._challenge(send, "invalid_token")

            user_id = tok.user_id
            try:
                tenant = vault.tenant_for_user(s, user_id)
            except vault.NoConnection:
                audit.record(s, "mcp.no_connection", user_id=user_id, client_ip=client_ip)
                return await self._json(send, 403, {
                    "error": "no_odoo_connection",
                    "error_description": "Connect your Odoo at the gateway before using this connector.",
                })
            except vault.ConnectionDisabled:
                audit.record(s, "mcp.disabled", user_id=user_id, client_ip=client_ip)
                return await self._json(send, 403, {
                    "error": "connection_disabled",
                    "error_description": "This connection has been disabled.",
                })

            if not self._rl.allow(user_id):
                audit.record(s, "mcp.rate_limited", user_id=user_id, client_ip=client_ip)
                return await self._json(send, 429, {
                    "error": "rate_limited",
                    "error_description": "Too many requests. Try again shortly.",
                })

            audit.record(s, "mcp.request", user_id=user_id, client_ip=client_ip,
                         detail={"path": scope.get("path")})

        # tenant carries the decrypted keys only for this request's lifetime;
        # the tool call selects which instance (or uses the account default).
        with use_tenant(tenant):
            await self.app(scope, receive, send)

    async def _json(self, send, status: int, payload: dict, extra_headers=None):
        body = json.dumps(payload).encode()
        hdrs = [(b"content-type", b"application/json")]
        if extra_headers:
            hdrs.extend(extra_headers)
        await send({"type": "http.response.start", "status": status, "headers": hdrs})
        await send({"type": "http.response.body", "body": body})

    async def _challenge(self, send, error: str):
        # Point the client at where to authenticate (RFC 9728 / MCP auth).
        iss = get_settings().issuer.rstrip("/")
        resource_meta = f'{iss}/.well-known/oauth-protected-resource'
        www = f'Bearer error="{error}", resource_metadata="{resource_meta}"'
        await self._json(
            send,
            401,
            {"error": error, "error_description": "Authentication required."},
            extra_headers=[(b"www-authenticate", www.encode())],
        )
