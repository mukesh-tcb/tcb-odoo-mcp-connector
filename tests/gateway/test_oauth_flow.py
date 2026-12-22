"""End-to-end OAuth 2.1 (PKCE) against the real gateway app, over SQLite.

register -> signup -> authorize -> token -> refresh, then a Bearer call to /mcp
that is correctly refused because this user has not connected an Odoo yet.
"""

from urllib.parse import parse_qs, urlparse

import pytest
from authlib.common.security import generate_token
from authlib.oauth2.rfc7636 import create_s256_code_challenge
from starlette.testclient import TestClient

from tcb_mcp_gateway.app import create_app

REDIRECT = "https://claude.ai/api/mcp/callback"


@pytest.fixture(scope="module")
def client():
    # one app per module: FastMCP's session manager is a singleton on `mcp`
    # and may only run once per process (as it does in production).
    with TestClient(create_app()) as c:
        yield c


def _register(client) -> str:
    r = client.post("/oauth/register", json={"client_name": "Test AI", "redirect_uris": [REDIRECT]})
    assert r.status_code == 201, r.text
    data = r.json()
    assert data["token_endpoint_auth_method"] == "none"
    return data["client_id"]


def test_discovery_documents(client):
    m = client.get("/.well-known/oauth-authorization-server").json()
    assert m["code_challenge_methods_supported"] == ["S256"]
    assert m["authorization_endpoint"].endswith("/oauth/authorize")
    pr = client.get("/.well-known/oauth-protected-resource").json()
    assert pr["resource"].endswith("/mcp")
    assert pr["authorization_servers"]


def test_authorize_requires_login(client):
    # not logged in -> redirected to /login
    r = client.get(
        "/oauth/authorize",
        params={"response_type": "code", "client_id": "x", "redirect_uri": REDIRECT},
        follow_redirects=False,
    )
    assert r.status_code == 302
    assert "/login" in r.headers["location"]


def test_full_pkce_flow(client):
    client_id = _register(client)

    # sign up (sets the session cookie on the TestClient)
    r = client.post("/signup", data={
        "email": "flow@example.com", "password": "a-long-password-123",
        "csrf": _csrf(client, "/signup"),
    }, follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/dashboard"

    # authorize with PKCE
    verifier = generate_token(48)
    challenge = create_s256_code_challenge(verifier)
    r = client.get("/oauth/authorize", params={
        "response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT,
        "scope": "odoo", "state": "st-123",
        "code_challenge": challenge, "code_challenge_method": "S256",
    }, follow_redirects=False)
    assert r.status_code in (302, 303), r.text
    loc = urlparse(r.headers["location"])
    q = parse_qs(loc.query)
    assert q["state"] == ["st-123"]
    code = q["code"][0]

    # exchange code for tokens (public client: no secret, PKCE verifier instead)
    r = client.post("/oauth/token", data={
        "grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
        "client_id": client_id, "code_verifier": verifier,
    })
    assert r.status_code == 200, r.text
    tok = r.json()
    assert tok["token_type"].lower() == "bearer"
    access, refresh = tok["access_token"], tok["refresh_token"]

    # wrong PKCE verifier must fail (replay / interception protection).
    # The code was already consumed above, but a wrong verifier must never
    # succeed regardless.
    r_bad = client.post("/oauth/token", data={
        "grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
        "client_id": client_id, "code_verifier": "wrong-verifier",
    })
    assert r_bad.status_code >= 400

    # use the access token on /mcp: this user has no Odoo yet -> 403, not a leak
    r = client.get("/mcp", headers={"Authorization": f"Bearer {access}"})
    assert r.status_code == 403
    assert r.json()["error"] == "no_odoo_connection"

    # refresh rotates: new access token differs AND the old one is now revoked
    r = client.post("/oauth/token", data={
        "grant_type": "refresh_token", "refresh_token": refresh, "client_id": client_id,
    })
    assert r.status_code == 200, r.text
    new_access = r.json()["access_token"]
    assert new_access != access
    # the rotated-out access token must no longer authenticate
    r = client.get("/mcp", headers={"Authorization": f"Bearer {access}"})
    assert r.status_code == 401


def _csrf(client, path) -> str:
    """Fetch a page so the session gets a CSRF token, then read it from the form."""
    html = client.get(path).text
    import re

    m = re.search(r'name="csrf" value="([^"]+)"', html)
    assert m, "no csrf token on page"
    return m.group(1)
