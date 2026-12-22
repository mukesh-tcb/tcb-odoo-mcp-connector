"""The security-critical path: Bearer token -> correct tenant's Odoo, isolated.

Drives TenantMiddleware wrapping a tiny echo app that reports which Odoo
connection is bound in the request context.
"""

import time

from starlette.testclient import TestClient

from tcb_mcp_gateway import crypto, vault
from tcb_mcp_gateway.db import session_scope
from tcb_mcp_gateway.middleware import TenantMiddleware
from tcb_mcp_gateway.models import AppUser, OAuth2Token
from tcb_odoo_mcp.credentials import current_conn


async def _echo(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif msg["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    # report the Odoo URL bound for this request (proves tenant binding)
    body = current_conn().url.encode()
    await send({"type": "http.response.start", "status": 200,
                "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": body})


def _mk_user(email, odoo_url, enabled=True):
    with session_scope() as s:
        u = AppUser(email=email, password_hash=crypto.hash_password("pw" * 7))
        s.add(u)
        s.flush()
        vault.upsert_connection(s, u, odoo_url=odoo_url, odoo_db="d", api_key="key-" + email)
        uid = u.id
    if not enabled:
        with session_scope() as s:
            from tcb_mcp_gateway.models import OdooConnection

            s.query(OdooConnection).filter_by(user_id=uid).one().is_enabled = False
    return uid


def _mk_token(uid, token):
    with session_scope() as s:
        s.add(OAuth2Token(
            user_id=uid, client_id="c", token_type="Bearer", scope="odoo",
            access_token=token, refresh_token=token + "-r",
            issued_at=int(time.time()), expires_in=3600,
        ))


def _client():
    return TestClient(TenantMiddleware(_echo))


def test_missing_token_challenges():
    r = _client().get("/mcp")
    assert r.status_code == 401
    assert "resource_metadata" in r.headers.get("www-authenticate", "")


def test_invalid_token_rejected():
    r = _client().get("/mcp", headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401


def test_binds_correct_tenant_and_isolates():
    a = _mk_user("a@ex.com", "https://a.odoo.com")
    b = _mk_user("b@ex.com", "https://b.odoo.com")
    _mk_token(a, "tok-a")
    _mk_token(b, "tok-b")
    c = _client()

    ra = c.get("/mcp", headers={"Authorization": "Bearer tok-a"})
    rb = c.get("/mcp", headers={"Authorization": "Bearer tok-b"})
    assert ra.text == "https://a.odoo.com"
    assert rb.text == "https://b.odoo.com"  # never a's

    # after the request, context is clean again (no leak to the fallback)
    assert current_conn().url == ""


def test_disabled_tenant_blocked():
    uid = _mk_user("off2@ex.com", "https://off.odoo.com", enabled=False)
    _mk_token(uid, "tok-off")
    r = _client().get("/mcp", headers={"Authorization": "Bearer tok-off"})
    assert r.status_code == 403
    assert r.json()["error"] == "connection_disabled"


def test_rate_limit():
    uid = _mk_user("rl@ex.com", "https://rl.odoo.com")
    _mk_token(uid, "tok-rl")
    c = _client()
    codes = [c.get("/mcp", headers={"Authorization": "Bearer tok-rl"}).status_code
             for _ in range(7)]
    assert 429 in codes
    assert codes.count(200) <= 5  # limit is 5/min in tests
