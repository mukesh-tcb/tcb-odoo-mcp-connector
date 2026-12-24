"""Where each request's Odoo connection comes from.

This is the seam that makes the connector multi-tenant.

- In single-tenant / stdio mode nothing sets a connection, so it falls back to
    one connection read from environment variables (the original behaviour).
- In hosted / multi-tenant mode a gateway wraps each incoming request in
    `use_connection(conn)`` with the connection resolved for the authenticated
    user, so every tool in that request talks to that user's own Odoo and never
    another tenant's.

The tools only ever call ``get_odoo()`` / ``writes_allowed()``; they never read
the environment or hold a global client themselves.
"""

import contextvars
import os
from dataclasses import dataclass

from .odoo_client import OdooClient


@dataclass
class OdooConn:
    """One Odoo connection's settings for one tenant/user."""

    url: str
    db: str
    username: str | None = None
    password: str | None = None
    api_key: str | None = None
    # writes are off by default so a misused tool cannot change data
    allow_writes: bool = False
    # Human label the user gave this instance ("Production", "Staging", ...).
    # Used to pick between several Odoos on one account; None in stdio mode.
    label: str | None = None
    # Whether this is the account's default instance (used when a tool call does
    # not name one). Exactly one of a user's connections is the default.
    is_default: bool = False

    def validate(self) -> None:
        missing = []
        if not self.url:
            missing.append("url (ODOO_URL)")
        if not self.db:
            missing.append("db (ODOO_DB)")
        if not self.api_key and not (self.username and self.password):
            missing.append("api_key (ODOO_API_KEY) or username + password")
        if missing:
            raise RuntimeError("Missing Odoo connection settings: " + ", ".join(missing))


def conn_from_env() -> OdooConn:
    """Build a connection from environment variables (single-tenant / stdio)."""
    return OdooConn(
        url=os.environ.get("ODOO_URL", "").strip(),
        db=os.environ.get("ODOO_DB", "").strip(),
        username=os.environ.get("ODOO_USERNAME", "").strip() or None,
        password=os.environ.get("ODOO_PASSWORD", "").strip() or None,
        api_key=os.environ.get("ODOO_API_KEY", "").strip() or None,
        allow_writes=os.environ.get("TCB_ODOO_ALLOW_WRITES", "").lower() in ("1", "true", "yes"),
    )


# Per-request connection and its cached client. A gateway sets these inside
# use_connection(); outside of it they are None and the default path is used.
_current_conn: contextvars.ContextVar["OdooConn | None"] = contextvars.ContextVar(
    "tcb_odoo_conn", default=None
)
_current_client: contextvars.ContextVar["OdooClient | None"] = contextvars.ContextVar(
    "tcb_odoo_client", default=None
)

# Process-wide default used when no per-request connection is set (stdio).
# A cached client keeps the single-tenant behaviour of authenticating once.
_default_conn: "OdooConn | None" = None
_default_client: "OdooClient | None" = None


def set_default_conn(conn: "OdooConn | None") -> None:
    """Set the process-wide connection used in single-tenant / stdio mode."""
    global _default_conn, _default_client
    _default_conn = conn
    _default_client = None


class use_connection:
    """Bind the current request to one tenant's Odoo connection.

    A hosted gateway resolves the authenticated user's connection and runs the
    tool call inside ``with use_connection(conn):`` so get_odoo() in that request
    returns a client for that connection only.
    """

    def __init__(self, conn: OdooConn):
        self._conn = conn
        self._conn_token = None
        self._client_token = None

    def __enter__(self) -> OdooConn:
        self._conn_token = _current_conn.set(self._conn)
        # force a fresh client bound to this connection for this request
        self._client_token = _current_client.set(None)
        return self._conn

    def __exit__(self, *exc) -> None:
        _current_client.reset(self._client_token)
        _current_conn.reset(self._conn_token)


def current_conn() -> OdooConn:
    """The connection in effect for the current request (or the default)."""
    conn = _current_conn.get()
    if conn is not None:
        return conn
    if _default_conn is not None:
        return _default_conn
    # zero-config stdio: read the environment on first use
    return conn_from_env()


def get_odoo() -> OdooClient:
    """An Odoo client for the current request's connection.

    Reuses a client within the same request (and a single cached client in
    stdio mode) so the login round-trip is not repeated on every tool call.
    """
    # per-request client (set by use_connection)
    client = _current_client.get()
    if client is not None:
        return client

    if _current_conn.get() is None:
        # default / stdio path: cache one client for the whole process
        global _default_client
        if _default_client is None:
            conn = _default_conn or conn_from_env()
            conn.validate()
            _default_client = OdooClient(
                conn.url, conn.db, conn.username, conn.password, conn.api_key
            )
        return _default_client

    # per-request path: build and cache a client for this request only
    conn = current_conn()
    conn.validate()
    client = OdooClient(conn.url, conn.db, conn.username, conn.password, conn.api_key)
    _current_client.set(client)
    return client


def writes_allowed() -> bool:
    """Whether writes are enabled for the current request's connection."""
    return current_conn().allow_writes


# ---------------------------------------------------------------------------
# Multi-connection (one account, several Odoo instances)
#
# A hosted gateway may give one authenticated user several Odoo connections.
# The user's AI client picks which one a tool call hits by passing a
# ``connection`` label; when it omits one, the account's default is used.
# ---------------------------------------------------------------------------


@dataclass
class Tenant:
    """The set of Odoo connections available to one authenticated user."""

    # label (lower-cased) -> OdooConn
    connections: dict[str, OdooConn]
    default_label: str | None = None

    def resolve(self, selector: str | None) -> OdooConn:
        """Pick a connection by label (case-insensitive), or the default."""
        if not self.connections:
            raise RuntimeError("This account has no enabled Odoo connection.")
        if selector is None or not str(selector).strip():
            key = (self.default_label or "").lower()
            conn = self.connections.get(key)
            if conn is None:
                # no explicit default marked: fall back to the only / first one
                conn = next(iter(self.connections.values()))
            return conn
        key = str(selector).strip().lower()
        conn = self.connections.get(key)
        if conn is not None:
            return conn
        available = ", ".join(sorted(c.label or "?" for c in self.connections.values()))
        raise ValueError(
            f"Unknown Odoo connection '{selector}'. Available: {available}. "
            "Call list_connections to see them, or omit it to use the default."
        )


_tenant: contextvars.ContextVar["Tenant | None"] = contextvars.ContextVar(
    "tcb_odoo_tenant", default=None
)


class use_tenant:
    """Bind the current request to an authenticated user's set of connections.

    On enter the active connection is set to the user's default, so a tool that
    does not name one still works; ``select_connection`` then overrides it for
    the rest of that tool call.
    """

    def __init__(self, tenant: Tenant):
        self._tenant = tenant
        self._tenant_token = None
        self._conn_token = None
        self._client_token = None

    def __enter__(self) -> Tenant:
        self._tenant_token = _tenant.set(self._tenant)
        default = self._tenant.resolve(None)
        self._conn_token = _current_conn.set(default)
        self._client_token = _current_client.set(None)
        return self._tenant

    def __exit__(self, *exc) -> None:
        _current_client.reset(self._client_token)
        _current_conn.reset(self._conn_token)
        _tenant.reset(self._tenant_token)


def select_connection(selector: str | None = None) -> OdooConn:
    """Make the named connection active for the rest of this tool call.

    In hosted multi-connection mode the tool passes its ``connection`` argument
    here first; everything after it (get_odoo(), writes_allowed()) then talks to
    the chosen Odoo. In single-tenant / stdio mode there is no tenant registry,
    so the selector is ignored and the one configured connection is used.
    """
    tenant = _tenant.get()
    if tenant is None:
        # stdio / single-tenant: one connection, selector is a no-op.
        return current_conn()
    conn = tenant.resolve(selector)
    # override the active connection for this request; use_tenant() restores it.
    _current_conn.set(conn)
    _current_client.set(None)
    return conn


def available_connections() -> list[dict]:
    """Non-secret list of the connections the current account can use."""
    tenant = _tenant.get()
    if tenant is None:
        conn = current_conn()
        return [{
            "label": conn.label or "default",
            "odoo_url": conn.url,
            "odoo_db": conn.db,
            "allow_writes": conn.allow_writes,
            "is_default": True,
        }]
    out = []
    for conn in tenant.connections.values():
        out.append({
            "label": conn.label,
            "odoo_url": conn.url,
            "odoo_db": conn.db,
            "allow_writes": conn.allow_writes,
            "is_default": conn.is_default,
        })
    out.sort(key=lambda c: (not c["is_default"], (c["label"] or "").lower()))
    return out
