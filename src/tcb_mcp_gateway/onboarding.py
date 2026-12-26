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

import ipaddress
import secrets
import socket
from urllib.parse import quote, urlparse

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse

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


# Client-side: ask the server for the databases on the entered Odoo URL and
# offer them as suggestions on the Database field. Manual typing still works.
_DB_SCRIPT = (
    "<script>"
    "function tgFetchDbs(btn){"
    "var form=btn.closest('form');"
    "var url=(form.querySelector('[name=odoo_url]').value||'').trim();"
    "var st=form.querySelector('.dbstatus');"
    "if(!url){st.textContent='Enter the Odoo URL first.';return;}"
    "st.textContent='Checking the server...';"
    "var body=new URLSearchParams();"
    "body.append('csrf', form.querySelector('[name=csrf]').value);"
    "body.append('odoo_url', url);"
    "fetch('/odoo/databases',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:body.toString()})"
    ".then(function(r){return r.json();}).then(function(d){"
    "var box=form.querySelector('.dbchips'); box.innerHTML='';"
    "var fld=form.querySelector('[name=odoo_db]');"
    "if(d.databases && d.databases.length){"
    "d.databases.forEach(function(n){"
    "var b=document.createElement('button');b.type='button';b.className='mini dbchip';b.textContent=n;"
    "b.onclick=function(){fld.value=n;"
    "Array.prototype.forEach.call(box.children,function(c){c.classList.remove('sel');});b.classList.add('sel');};"
    "box.appendChild(b);});"
    "if(d.databases.length===1){fld.value=d.databases[0];box.firstChild.classList.add('sel');"
    "st.textContent='Found 1 database and filled it in below. Change it if needed.';}"
    "else{st.textContent='Found '+d.databases.length+' databases. Click one to use it.';}"
    "}else{st.textContent=d.error||'No databases listed. Type the name manually.';}"
    "}).catch(function(){st.textContent='Could not reach the server. Type the database name manually.';});"
    "}"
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
 .actions{{display:flex;flex-wrap:wrap;gap:.4rem;margin-top:.6rem}}
 .actions form{{margin:0}}
 button.mini{{margin:0;padding:.3rem .6rem;font-size:.8rem;background:#eef2ff;color:#3730a3;border:1px solid #c7d2fe}}
 button.mini.danger{{background:#fef2f2;color:#991b1b;border-color:#fecaca}}
 .dbchips{{display:flex;flex-wrap:wrap;gap:.4rem;margin:.3rem 0}}
 button.dbchip{{margin:0}} button.dbchip.sel{{background:#4f46e5;color:#fff;border-color:#4f46e5}}
</style></head><body>{body}{_PW_SCRIPT}{_DB_SCRIPT}</body></html>"""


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


def _conn_card(request: Request, cv) -> str:
    """One connection as a card with its per-instance actions."""
    csrf = _csrf(request)
    default_badge = (
        ' <span style="background:#ecfdf5;color:#065f46;font-size:.72rem;'
        'padding:.1rem .4rem;border-radius:5px;vertical-align:middle">DEFAULT</span>'
        if cv.is_default else ""
    )
    status = "enabled" if cv.is_enabled else "disabled"
    writes = "ON" if cv.allow_writes else "off (read-only)"

    actions = []
    if not cv.is_default and cv.is_enabled:
        actions.append(
            f'<form method="post" action="/connections/set-default" style="display:inline">'
            f'<input type="hidden" name="csrf" value="{csrf}">'
            f'<input type="hidden" name="conn_id" value="{_attr(cv.id)}">'
            f'<button type="submit" class="mini">Make default</button></form>'
        )
    actions.append(
        f'<form method="post" action="/connections/toggle-writes" style="display:inline">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="conn_id" value="{_attr(cv.id)}">'
        f'<input type="hidden" name="to" value="{0 if cv.allow_writes else 1}">'
        f'<button type="submit" class="mini">{"Make read-only" if cv.allow_writes else "Allow writes"}</button></form>'
    )
    actions.append(
        f'<form method="post" action="/connections/toggle-enabled" style="display:inline">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="conn_id" value="{_attr(cv.id)}">'
        f'<input type="hidden" name="to" value="{0 if cv.is_enabled else 1}">'
        f'<button type="submit" class="mini">{"Disable" if cv.is_enabled else "Enable"}</button></form>'
    )
    actions.append(
        f'<form method="post" action="/connections/remove" style="display:inline" '
        f'onsubmit="return confirm(\'Remove {_attr(cv.label)}?\')">'
        f'<input type="hidden" name="csrf" value="{csrf}">'
        f'<input type="hidden" name="conn_id" value="{_attr(cv.id)}">'
        f'<button type="submit" class="mini danger">Remove</button></form>'
    )

    return f"""<div class="card">
 <p><b style="font-size:1.05rem">{_attr(cv.label)}</b>{default_badge}</p>
 <p><b>URL:</b> <code>{_attr(cv.odoo_url)}</code><br>
    <b>Database:</b> <code>{_attr(cv.odoo_db)}</code><br>
    <b>API key:</b> <code>{cv.api_key_masked}</code><br>
    <b>Writes:</b> {writes} &nbsp; <b>Status:</b> {status}</p>
 <div class="actions">{''.join(actions)}</div>
</div>"""


def _add_form(request: Request, first: bool) -> str:
    heading = "Connect your Odoo" if first else "Add another Odoo instance"
    default_note = "" if first else (
        '<label><input type="checkbox" name="make_default" style="width:auto"> '
        "Make this the default instance.</label>"
    )
    label_ph = "My Odoo" if first else "Production / Staging / Client X"
    return f"""<div class="card">
 <h3>{heading}</h3>
 <form method="post" action="/connect">
  <input type="hidden" name="csrf" value="{_csrf(request)}">
  <label>Name <span class="muted">(how you'll refer to this instance)</span></label>
  <input name="label" placeholder="{label_ph}" required>
  <label>Odoo URL</label><input name="odoo_url" placeholder="https://mycompany.odoo.com" required>
  <button type="button" class="mini" onclick="tgFetchDbs(this)" style="margin-top:.4rem">Fetch databases</button>
  <div class="dbstatus muted" style="margin-top:.3rem"></div>
  <div class="dbchips"></div>
  <label>Database</label>
  <input name="odoo_db" placeholder="mycompany" required>
  <label>Login <span class="muted">(email/username)</span></label><input name="odoo_login" placeholder="you@company.com">
  <label>API key <span class="muted">(Odoo &rarr; Preferences &rarr; Account Security)</span></label>
  <input name="api_key" type="password" required>
  <label><input type="checkbox" name="allow_writes" style="width:auto"> Allow writes (create/update). Leave off for read-only.</label>
  {default_note}
  <button type="submit">Test &amp; add</button>
 </form>
</div>"""


async def dashboard(request: Request):
    user = _current_user(request)
    if user is None:
        return RedirectResponse("/login", status_code=302)

    with session_scope() as s:
        conns = vault.list_connections(s, user.id)
        views = [vault.view(c) for c in conns]

    from .settings import get_settings
    mcp_url = f"{get_settings().issuer.rstrip('/')}/mcp"

    err = request.query_params.get("err", "")
    err_html = f"<p class='err'>{_attr(err)}</p>" if err else ""

    if views:
        cards = "".join(_conn_card(request, cv) for cv in views)
        usage = (
            '<p class="muted">Ask your AI client to target one by name, e.g. '
            '"in my <i>Production</i> Odoo, list draft invoices". Omit the name to use the default. '
            'The tool <code>list_connections</code> shows them all.</p>'
            if len(views) > 1 else ""
        )
        mcp_card = f"""<div class="card">
 <h3>Use it in your AI client</h3>
 <p class="muted">Add this as a custom MCP connector URL:</p>
 <p><code>{_attr(mcp_url)}</code></p>
 {usage}
 <p class="muted">Your AI client will send you here to log in once, then you can ask it about your Odoo.</p>
</div>"""
        body_mid = cards + _add_form(request, first=False) + mcp_card
    else:
        body_mid = _add_form(request, first=True)

    body = f"""<h1>Your connector</h1>
<p class="muted">Signed in as {_attr(user.email)} &middot; <a href="/logout">log out</a></p>
{err_html}
{body_mid}"""
    return HTMLResponse(_page("Dashboard", body))


async def connect(request: Request):
    user = _current_user(request)
    if user is None:
        return RedirectResponse("/login", status_code=302)
    form = await request.form()
    if not _check_csrf(request, form):
        return HTMLResponse(_page("Connect", "<p class='err'>Session expired, try again.</p>"), 400)

    label = (form.get("label") or "My Odoo").strip() or "My Odoo"
    odoo_url = (form.get("odoo_url") or "").strip().rstrip("/")
    odoo_db = (form.get("odoo_db") or "").strip()
    odoo_login = (form.get("odoo_login") or "").strip() or None
    api_key = (form.get("api_key") or "").strip()
    allow_writes = form.get("allow_writes") == "on"
    make_default = form.get("make_default") == "on"

    ok, message = _test_odoo(odoo_url, odoo_db, odoo_login, api_key)
    if not ok:
        body = f"""<h1>Connection failed</h1><p class="err">{_attr(message)}</p>
<p><a href="/dashboard">Back</a></p>"""
        return HTMLResponse(_page("Connect", body), 400)

    with session_scope() as s:
        u = s.query(AppUser).filter_by(id=user.id).one()
        try:
            vault.add_connection(
                s, u, odoo_url=odoo_url, odoo_db=odoo_db, api_key=api_key,
                odoo_login=odoo_login, allow_writes=allow_writes,
                label=label, make_default=make_default,
            )
        except vault.DuplicateLabel as exc:
            return RedirectResponse(f"/dashboard?err={_q(str(exc))}", status_code=302)
        audit.record(s, "odoo.connected", user_id=user.id,
                     client_ip=request.client.host if request.client else None,
                     detail={"label": label, "odoo_url": odoo_url, "odoo_db": odoo_db,
                             "allow_writes": allow_writes})
    return RedirectResponse("/dashboard", status_code=302)


async def list_databases(request: Request):
    """Return the databases on a user-supplied Odoo server, for the connect form.

    Logged-in + CSRF only, and the URL is SSRF-guarded. Many production Odoo
    servers disable database listing; then we return an empty list and the user
    types the name by hand.
    """
    user = _current_user(request)
    if user is None:
        return JSONResponse({"error": "Not signed in."}, status_code=401)
    form = await request.form()
    if not _check_csrf(request, form):
        return JSONResponse({"error": "Session expired, reload the page."}, status_code=400)

    url = (form.get("odoo_url") or "").strip().rstrip("/")
    ok, why = _outbound_url_ok(url)
    if not ok:
        return JSONResponse({"error": why}, status_code=200)
    try:
        dbs = OdooClient(url, "", None, None, None).list_databases()
        if not isinstance(dbs, list):
            dbs = []
        # keep it a plain list of strings
        dbs = [str(d) for d in dbs]
        return JSONResponse({"databases": dbs})
    except Exception:  # noqa: BLE001 - list_db is often disabled; that is fine
        return JSONResponse({
            "databases": [],
            "error": "This server does not list its databases. Type the database name.",
        })


async def _conn_action(request: Request):
    """Shared guard for the per-connection POST actions."""
    user = _current_user(request)
    if user is None:
        return None, RedirectResponse("/login", status_code=302)
    form = await request.form()
    if not _check_csrf(request, form):
        return None, HTMLResponse(_page("Action", "<p class='err'>Session expired, try again.</p>"), 400)
    return (user, form), None


async def set_default(request: Request):
    ctx, resp = await _conn_action(request)
    if resp is not None:
        return resp
    user, form = ctx
    with session_scope() as s:
        try:
            vault.set_default(s, user.id, (form.get("conn_id") or "").strip())
            audit.record(s, "odoo.set_default", user_id=user.id,
                         client_ip=request.client.host if request.client else None)
        except vault.NoConnection as exc:
            return RedirectResponse(f"/dashboard?err={_q(str(exc))}", status_code=302)
    return RedirectResponse("/dashboard", status_code=302)


async def toggle_writes(request: Request):
    ctx, resp = await _conn_action(request)
    if resp is not None:
        return resp
    user, form = ctx
    with session_scope() as s:
        try:
            vault.set_writes(s, user.id, (form.get("conn_id") or "").strip(),
                             form.get("to") == "1")
            audit.record(s, "odoo.toggle_writes", user_id=user.id,
                         client_ip=request.client.host if request.client else None,
                         detail={"to": form.get("to")})
        except vault.NoConnection as exc:
            return RedirectResponse(f"/dashboard?err={_q(str(exc))}", status_code=302)
    return RedirectResponse("/dashboard", status_code=302)


async def toggle_enabled(request: Request):
    ctx, resp = await _conn_action(request)
    if resp is not None:
        return resp
    user, form = ctx
    with session_scope() as s:
        try:
            vault.set_enabled(s, user.id, (form.get("conn_id") or "").strip(),
                              form.get("to") == "1")
            audit.record(s, "odoo.toggle_enabled", user_id=user.id,
                         client_ip=request.client.host if request.client else None,
                         detail={"to": form.get("to")})
        except vault.NoConnection as exc:
            return RedirectResponse(f"/dashboard?err={_q(str(exc))}", status_code=302)
    return RedirectResponse("/dashboard", status_code=302)


async def remove_connection(request: Request):
    ctx, resp = await _conn_action(request)
    if resp is not None:
        return resp
    user, form = ctx
    with session_scope() as s:
        try:
            vault.remove_connection(s, user.id, (form.get("conn_id") or "").strip())
            audit.record(s, "odoo.disconnected", user_id=user.id,
                         client_ip=request.client.host if request.client else None)
        except vault.NoConnection as exc:
            return RedirectResponse(f"/dashboard?err={_q(str(exc))}", status_code=302)
    return RedirectResponse("/dashboard", status_code=302)


# ---------- internals ----------

def _outbound_url_ok(url: str) -> tuple[bool, str]:
    """Guard the outbound request to a user-supplied Odoo URL (anti-SSRF).

    Only http/https, and the host must not resolve to a loopback, private,
    link-local, reserved or otherwise internal address (so the gateway cannot
    be used to reach internal services or the cloud metadata endpoint).
    """
    try:
        u = urlparse(url)
    except Exception:
        return False, "Invalid URL."
    if u.scheme not in ("http", "https"):
        return False, "Odoo URL must start with http:// or https://"
    host = u.hostname
    if not host:
        return False, "The URL has no host."
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except Exception:
        return False, "Could not resolve that host."
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            return False, "That URL points to an internal address and is not allowed."
    return True, ""


def _test_odoo(url: str, db: str, login: str | None, api_key: str) -> tuple[bool, str]:
    """Make one authenticated call to confirm the credentials before storing."""
    ok, why = _outbound_url_ok(url)
    if not ok:
        return False, why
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


def _q(s: str) -> str:
    """URL-encode a value for a redirect query string."""
    return quote(str(s), safe="")
