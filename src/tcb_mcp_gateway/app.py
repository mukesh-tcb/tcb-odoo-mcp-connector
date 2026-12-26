"""The Starlette application that ties the gateway together.

Routes:
- onboarding site (/, /signup, /login, /logout, /dashboard, /connect, /disconnect)
- OAuth 2.1 (/.well-known/*, /oauth/*)
- the MCP endpoint (/mcp), behind the tenant-resolving bearer-auth middleware

The MCP app is mounted last as a catch-all, so the explicit routes above win.
"""

import contextlib

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.routing import Mount, Route

from tcb_odoo_mcp.server import mcp

from . import oauth_endpoints as oauth
from . import onboarding as ob
from .db import create_all
from .middleware import TenantMiddleware
from .settings import get_settings


def _check_config() -> None:
    s = get_settings()
    missing = []
    if not s.fernet_key:
        missing.append("TCB_GW_FERNET_KEY")
    if not s.session_secret:
        missing.append("TCB_GW_SESSION_SECRET")
    if missing:
        raise RuntimeError(
            "Missing required gateway settings: "
            + ", ".join(missing)
            + ". Generate a Fernet key with `python -m tcb_mcp_gateway.manage gen-fernet-key`."
        )


def create_app() -> Starlette:
    _check_config()
    settings = get_settings()

    if settings.dev_insecure:
        # Local development only: let Authlib accept http:// URLs. In production
        # dev_insecure is false and OAuth is served over https.
        import os

        os.environ.setdefault("AUTHLIB_INSECURE_TRANSPORT", "1")

    mcp_app = mcp.streamable_http_app()  # Starlette app serving /mcp (+ its lifespan)

    @contextlib.asynccontextmanager
    async def lifespan(app):
        create_all()
        # run the MCP streamable-HTTP session manager for the app's lifetime
        async with mcp_app.router.lifespan_context(mcp_app):
            yield

    routes = [
        Route("/", ob.home),
        Route("/signup", ob.signup, methods=["GET", "POST"]),
        Route("/login", ob.login, methods=["GET", "POST"]),
        Route("/logout", ob.logout, methods=["GET", "POST"]),
        Route("/dashboard", ob.dashboard),
        Route("/connect", ob.connect, methods=["POST"]),
        Route("/odoo/databases", ob.list_databases, methods=["POST"]),
        Route("/connections/set-default", ob.set_default, methods=["POST"]),
        Route("/connections/toggle-writes", ob.toggle_writes, methods=["POST"]),
        Route("/connections/toggle-enabled", ob.toggle_enabled, methods=["POST"]),
        Route("/connections/remove", ob.remove_connection, methods=["POST"]),
        Route("/.well-known/oauth-authorization-server", oauth.authorization_server_metadata),
        Route("/.well-known/oauth-protected-resource", oauth.protected_resource_metadata),
        Route("/oauth/register", oauth.register, methods=["POST"]),
        Route("/oauth/authorize", oauth.authorize, methods=["GET"]),
        Route("/oauth/token", oauth.issue_token, methods=["POST"]),
        Route("/oauth/revoke", oauth.revoke, methods=["POST"]),
        # MCP endpoint, bearer-authenticated + tenant-scoped. Catch-all, last.
        Mount("/", app=TenantMiddleware(mcp_app)),
    ]

    middleware = [
        Middleware(
            SessionMiddleware,
            secret_key=settings.session_secret,
            https_only=not settings.dev_insecure,
            same_site="strict",
            max_age=60 * 60 * 12,
        )
    ]

    return Starlette(routes=routes, middleware=middleware, lifespan=lifespan)
