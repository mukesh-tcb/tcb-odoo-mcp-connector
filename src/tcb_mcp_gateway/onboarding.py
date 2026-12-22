"""The small onboarding site: sign up / log in, then connect your Odoo.

This is the only UI in the gateway. It is NOT the "chat frontend" the client
did not want - the user's own AI client is the chat UI. This site exists only so
a tenant can create an account and store their Odoo URL + API key once, safely.

Security notes:
- State-changing POSTs require a session CSRF token (double-submit via the
  session cookie, which is SameSite=Strict).
- Passwords are argon2-hashed; a minimum length and a tiny common-password
  blocklist are enforced. Production should raise the minimum to 15 or add MFA.
- On "connect", the Odoo credentials are tested with a real authenticated call
  before anything is stored, so bad credentials are not saved.
- The API key is shown only masked (last 4) after it is stored, and never
  returned in full.
"""

import secrets

from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse

from tcb_odoo_mcp.odoo_client import OdooClient

from . import audit, crypto, vault
from .db import session_scope
from .models import AppUser

MIN_PASSWORD_LEN = 12
_COMMON = {"password", "123456", "12345678", "qwerty", "password1", "letmein", "admin123"}


# ---------- helpers ----------

def _csrf(request: Request) -> str:
    tok = request.session.get("csrf")
    if not tok:
        tok = secrets.token_urlsafe(24)
        request.session["csrf"] = tok
    return tok


def _check_csrf(request: Request, form) -> bool:
    expected = request.session.get("csrf")
    got = form.get("csrf", "")
    return bool(expected) and secrets.compare_digest(str(expected), str(got))


# Eye icon shown on password fields; clicking it toggles the value's visibility.
_EYE_SVG = (
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" '
    'stroke="currentColor" stroke-width="2"><path d="M1 12s4-7 11-7 11 7 '
    '11 7-4 7-11 7-11-7-11-7z"></path><circle cx="12" cy="12" r="3"></circle></svg>'
)

# Client-side only: flips the input type and swaps the icon. No value is sent anywhere.
_PW_SCRIPT = (
    "<script>"
    "var _EYE='" + _EYE_SVG + "';"
    'var _EYEOFF=\'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" '
    'stroke="currentColor" stroke-width="2"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 '
    '20C5 20 1 12 1 12a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 '
    '11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"></path>'
    '<line x1="1" y1="1" x2="23" y2="23"></line></svg>\';'
    "function tgPw(b){var p=b.parentNode.querySelector('input');"
    "var sh=p.type==='password';p.type=sh?'text':'password';"
    "b.innerHTML=sh?_EYEOFF:_EYE;"
    "b.setAttribute('aria-label',sh?'Hide password':'Show password');}"
    "</script>"
)


def _password_input(extra_attrs: str = "") -> str:
    """A password field with a show/hide eye button."""
    extra = (" " + extra_attrs) if extra_attrs else ""
    return (
        '<div class="pw-wrap">'
        f'<input name="password" type="password" required{extra}>'
        '<button type="button" class="eye" aria-label="Show password" '
        f'onclick="tgPw(this)">{_EYE_SVG}</button>'
        "</div>"
    )


def _page(title: str, body: str) -> str:
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} - TCB Odoo Connector</title>
<style>
 body{{font-family:system-ui,Segoe UI,Roboto,Arial,sans-serif;max-width:560px;margin:3rem auto;padding:0 1rem;color:#1f2937;}}
 h1{{font-size:1.4rem}} label{{display:block;margin:.6rem 0 .2rem;font-weight:600;font-size:.9rem}}
 input{{width:100%;padding:.55rem;border:1px solid #cbd5e1;border-radius:6px;font-size:1rem;box-sizing:border-box}}
 button{{margin-top:1rem;padding:.6rem 1rem;background:#4f46e5;color:#fff;border:0;border-radius:6px;font-size:1rem;cursor:pointer}}
 .muted{{color:#6b7280;font-size:.85rem}} .err{{background:#fef2f2;color:#991b1b;padding:.6rem;border-radius:6px}}
 .ok{{background:#f0fdf4;color:#166534;padding:.6rem;border-radius:6px}}
 .card{{border:1px solid #e5e7eb;border-radius:10px;padding:1rem;margin:1rem 0}}
 a{{color:#4f46e5}} code{{background:#f3f4f6;padding:.1rem .3rem;border-radius:4px}}
 .pw-wrap{{position:relative}} .pw-wrap input{{padding-right:2.6rem}}
 .pw-wrap .eye{{position:absolute;right:.5rem;top:50%;transform:translateY(-50%);margin:0;padding:.1rem .35rem;background:none;border:0;color:#6b7280;cursor:pointer;line-height:0}}
</style></head><body>{body}{_PW_SCRIPT}</body></html>"""


def _current_user(request: Request):
    uid = request.session.get("uid")
    if not uid:
        return None
    with session_scope() as s:
        u = s.query(AppUser).filter_by(id=uid, is_active=True).one_or_none()
        if u:
            s.expunge(u)
        return u


def _password_problem(pw: str) -> str | None:
    if len(pw) < MIN_PASSWORD_LEN:
        return f"Password must be at least {MIN_PASSWORD_LEN} characters."
    if pw.lower() in _COMMON:
        return "That password is too common."
    return None


# ---------- routes ----------

async def home(request: Request):
    if request.session.get("uid"):
        return RedirectResponse("/dashboard", status_code=302)
    return RedirectResponse("/login", status_code=302)


async def signup(request: Request):
    err = ""
    if request.method == "POST":
        form = await request.form()
        if not _check_csrf(request, form):
            return HTMLResponse(_page("Sign up", "<p class='err'>Session expired, try again.</p>"), 400)
        email = (form.get("email") or "").strip().lower()
        pw = form.get("password") or ""
        problem = _password_problem(pw)
        if "@" not in email:
            err = "Enter a valid email."
        elif problem:
            err = problem
        else:
            with session_scope() as s:
                if s.query(AppUser).filter_by(email=email).first():
                    err = "An account with that email already exists."
                else:
                    user = AppUser(email=email, password_hash=crypto.hash_password(pw))
                    s.add(user)
                    s.flush()
                    audit.record(s, "user.signup", user_id=user.id,
                                 client_ip=request.client.host if request.client else None)
                    request.session["uid"] = user.id
                    return RedirectResponse("/dashboard", status_code=302)
    body = f"""<h1>Create your account</h1>
{f"<p class='err'>{err}</p>" if err else ""}
<form method="post">
 <input type="hidden" name="csrf" value="{_csrf(request)}">
 <label>Email</label><input name="email" type="email" required autofocus>
 <label>Password <span class="muted">(min {MIN_PASSWORD_LEN} characters)</span></label>
 {_password_input(f'minlength="{MIN_PASSWORD_LEN}"')}
 <button type="submit">Sign up</button>
</form>
<p class="muted">Already have an account? <a href="/login">Log in</a></p>"""
    return HTMLResponse(_page("Sign up", body))


async def login(request: Request):
    err = ""
    nxt = request.query_params.get("next", "/dashboard")
    if request.method == "POST":
        form = await request.form()
        if not _check_csrf(request, form):
            return HTMLResponse(_page("Log in", "<p class='err'>Session expired, try again.</p>"), 400)
        nxt = form.get("next", "/dashboard")
        email = (form.get("email") or "").strip().lower()
        pw = form.get("password") or ""
        with session_scope() as s:
            user = s.query(AppUser).filter_by(email=email, is_active=True).one_or_none()
            if user and crypto.verify_password(user.password_hash, pw):
                request.session["uid"] = user.id
                audit.record(s, "user.login", user_id=user.id,
                             client_ip=request.client.host if request.client else None)
                return RedirectResponse(_safe_next(nxt), status_code=302)
            audit.record(s, "user.login_failed",
                         client_ip=request.client.host if request.client else None,
                         detail={"email_present": bool(user)})
            err = "Wrong email or password."
    body = f"""<h1>Log in</h1>
{f"<p class='err'>{err}</p>" if err else ""}
<form method="post">
 <input type="hidden" name="csrf" value="{_csrf(request)}">
 <input type="hidden" name="next" value="{_attr(nxt)}">
 <label>Email</label><input name="email" type="email" required autofocus>
 <label>Password</label>{_password_input()}
 <button type="submit">Log in</button>
</form>
<p class="muted">No account? <a href="/signup">Sign up</a></p>"""
    return HTMLResponse(_page("Log in", body))


async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=302)


async def dashboard(request: Request):
    user = _current_user(request)
    if user is None:
        return RedirectResponse("/login", status_code=302)

    from .models import OdooConnection

    with session_scope() as s:
        conn = s.query(OdooConnection).filter_by(user_id=user.id).one_or_none()
        conn_view = vault.view(conn) if conn else None

    from .settings import get_settings
    mcp_url = f"{get_settings().issuer.rstrip('/')}/mcp"

    if conn_view:
        status = "enabled" if conn_view.is_enabled else "disabled (contact admin)"
        writes = "ON" if conn_view.allow_writes else "off (read-only)"
        conn_html = f"""<div class="card">
 <p class="ok">Odoo connected.</p>
 <p><b>URL:</b> <code>{_attr(conn_view.odoo_url)}</code><br>
    <b>Database:</b> <code>{_attr(conn_view.odoo_db)}</code><br>
    <b>API key:</b> <code>{conn_view.api_key_masked}</code><br>
    <b>Writes:</b> {writes} &nbsp; <b>Status:</b> {status}</p>
 <form method="post" action="/disconnect" onsubmit="return confirm('Remove this Odoo connection?')">
   <input type="hidden" name="csrf" value="{_csrf(request)}">
   <button type="submit" style="background:#b91c1c">Disconnect Odoo</button>
 </form>
</div>
<div class="card">
 <h3>Use it in your AI client</h3>
 <p class="muted">Add this as a custom MCP connector URL:</p>
 <p><code>{_attr(mcp_url)}</code></p>
 <p class="muted">Your AI client will send you here to log in once, then you can ask it about your Odoo.</p>
</div>"""
    else:
        conn_html = f"""<div class="card">
 <h3>Connect your Odoo</h3>
 <form method="post" action="/connect">
  <input type="hidden" name="csrf" value="{_csrf(request)}">
  <label>Odoo URL</label><input name="odoo_url" placeholder="https://mycompany.odoo.com" required>
  <label>Database</label><input name="odoo_db" placeholder="mycompany" required>
  <label>Login <span class="muted">(email/username)</span></label><input name="odoo_login" placeholder="you@company.com">
  <label>API key <span class="muted">(Odoo &rarr; Preferences &rarr; Account Security)</span></label>
  <input name="api_key" type="password" required>
  <label><input type="checkbox" name="allow_writes" style="width:auto"> Allow writes (create/update). Leave off for read-only.</label>
  <button type="submit">Test &amp; connect</button>
 </form>
</div>"""

    body = f"""<h1>Your connector</h1>
<p class="muted">Signed in as {_attr(user.email)} &middot; <a href="/logout">log out</a></p>
{conn_html}"""
    return HTMLResponse(_page("Dashboard", body))


async def connect(request: Request):
    user = _current_user(request)
    if user is None:
        return RedirectResponse("/login", status_code=302)
    form = await request.form()
    if not _check_csrf(request, form):
        return HTMLResponse(_page("Connect", "<p class='err'>Session expired, try again.</p>"), 400)

    odoo_url = (form.get("odoo_url") or "").strip().rstrip("/")
    odoo_db = (form.get("odoo_db") or "").strip()
    odoo_login = (form.get("odoo_login") or "").strip() or None
    api_key = (form.get("api_key") or "").strip()
    allow_writes = form.get("allow_writes") == "on"

    ok, message = _test_odoo(odoo_url, odoo_db, odoo_login, api_key)
    if not ok:
        body = f"""<h1>Connection failed</h1><p class="err">{_attr(message)}</p>
<p><a href="/dashboard">Back</a></p>"""
        return HTMLResponse(_page("Connect", body), 400)

    with session_scope() as s:
        u = s.query(AppUser).filter_by(id=user.id).one()
        vault.upsert_connection(
            s, u, odoo_url=odoo_url, odoo_db=odoo_db, api_key=api_key,
            odoo_login=odoo_login, allow_writes=allow_writes,
        )
        audit.record(s, "odoo.connected", user_id=user.id,
                     client_ip=request.client.host if request.client else None,
                     detail={"odoo_url": odoo_url, "odoo_db": odoo_db, "allow_writes": allow_writes})
    return RedirectResponse("/dashboard", status_code=302)


async def disconnect(request: Request):
    user = _current_user(request)
    if user is None:
        return RedirectResponse("/login", status_code=302)
    form = await request.form()
    if not _check_csrf(request, form):
        return HTMLResponse(_page("Disconnect", "<p class='err'>Session expired, try again.</p>"), 400)
    from .models import OdooConnection

    with session_scope() as s:
        conn = s.query(OdooConnection).filter_by(user_id=user.id).one_or_none()
        if conn:
            s.delete(conn)
            audit.record(s, "odoo.disconnected", user_id=user.id,
                         client_ip=request.client.host if request.client else None)
    return RedirectResponse("/dashboard", status_code=302)


# ---------- internals ----------

def _test_odoo(url: str, db: str, login: str | None, api_key: str) -> tuple[bool, str]:
    """Make one authenticated call to confirm the credentials before storing."""
    if not (url.startswith("http://") or url.startswith("https://")):
        return False, "Odoo URL must start with http:// or https://"
    try:
        client = OdooClient(url, db, login, None, api_key)
        # forces authentication + a real read
        client.execute("res.users", "search_count", [[]])
        return True, "ok"
    except Exception as exc:  # noqa: BLE001 - surface a sanitized message only
        msg = str(exc)
        # never echo the api key back
        if api_key and api_key in msg:
            msg = msg.replace(api_key, "***")
        return False, f"Could not connect/authenticate to Odoo: {msg[:300]}"


def _safe_next(nxt: str) -> str:
    # only allow local redirects
    if nxt.startswith("/") and not nxt.startswith("//"):
        return nxt
    if nxt.startswith(("http://", "https://")):
        # allow same-issuer absolute URLs (the /oauth/authorize round-trip)
        from .settings import get_settings
        if nxt.startswith(get_settings().issuer.rstrip("/")):
            return nxt
    return "/dashboard"


def _attr(s: str) -> str:
    return (
        str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    )
