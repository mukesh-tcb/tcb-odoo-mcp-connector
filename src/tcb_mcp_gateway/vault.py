"""Per-user Odoo credential vault and tenant resolution.

A user may connect several Odoo instances to one account. Each is an
``OdooConnection`` row with its API key encrypted at rest; exactly one is the
account default. These helpers create, update, list and resolve them, and build
the in-memory ``Tenant`` the connector's seam expects. A decrypted API key lives
only for the lifetime of a request and is never written to a log or returned to
the caller or the model.
"""

from dataclasses import dataclass

from sqlalchemy.orm import Session

from tcb_odoo_mcp.credentials import OdooConn, Tenant

from . import crypto
from .models import AppUser, OdooConnection


@dataclass
class StoredConnectionView:
    """Non-secret view of a connection, safe to show in UI/logs."""

    id: str
    label: str
    odoo_url: str
    odoo_db: str
    odoo_login: str | None
    allow_writes: bool
    is_enabled: bool
    is_default: bool
    api_key_masked: str


class ConnectionDisabled(RuntimeError):
    pass


class NoConnection(RuntimeError):
    pass


class DuplicateLabel(ValueError):
    pass


def _normalise_label(label: str) -> str:
    label = (label or "").strip()
    return label or "My Odoo"


def list_connections(session: Session, user_id: str) -> list[OdooConnection]:
    """All of a user's connections, default first then by label."""
    rows = session.query(OdooConnection).filter_by(user_id=user_id).all()
    return sorted(rows, key=lambda c: (not c.is_default, c.label.lower()))


def _label_taken(session: Session, user_id: str, label: str, exclude_id: str | None = None) -> bool:
    q = session.query(OdooConnection).filter_by(user_id=user_id, label=label)
    if exclude_id:
        q = q.filter(OdooConnection.id != exclude_id)
    return q.first() is not None


def add_connection(
    session: Session,
    user: AppUser,
    *,
    odoo_url: str,
    odoo_db: str,
    api_key: str,
    odoo_login: str | None = None,
    allow_writes: bool = False,
    label: str = "My Odoo",
    make_default: bool = False,
) -> OdooConnection:
    """Add a new Odoo instance to this account (API key encrypted)."""
    label = _normalise_label(label)
    if _label_taken(session, user.id, label):
        raise DuplicateLabel(f"You already have a connection named '{label}'.")

    existing = session.query(OdooConnection).filter_by(user_id=user.id).count()
    is_default = make_default or existing == 0
    if is_default:
        _clear_defaults(session, user.id)

    conn = OdooConnection(
        user_id=user.id,
        label=label,
        odoo_url=odoo_url.rstrip("/"),
        odoo_db=odoo_db,
        odoo_login=odoo_login or None,
        api_key_encrypted=crypto.encrypt(api_key),
        allow_writes=allow_writes,
        is_default=is_default,
        is_enabled=True,
    )
    session.add(conn)
    session.flush()
    return conn


def upsert_connection(
    session: Session,
    user: AppUser,
    *,
    odoo_url: str,
    odoo_db: str,
    api_key: str,
    odoo_login: str | None = None,
    allow_writes: bool = False,
    label: str = "My Odoo",
) -> OdooConnection:
    """Create the connection, or replace the one with the same label.

    Kept for the single-connection path (first-time connect): if a connection
    with this label exists it is updated in place, otherwise a new one is added.
    """
    label = _normalise_label(label)
    conn = session.query(OdooConnection).filter_by(user_id=user.id, label=label).one_or_none()
    if conn is None:
        return add_connection(
            session, user, odoo_url=odoo_url, odoo_db=odoo_db, api_key=api_key,
            odoo_login=odoo_login, allow_writes=allow_writes, label=label,
        )
    conn.odoo_url = odoo_url.rstrip("/")
    conn.odoo_db = odoo_db
    conn.odoo_login = odoo_login or None
    conn.api_key_encrypted = crypto.encrypt(api_key)
    conn.allow_writes = allow_writes
    conn.is_enabled = True
    session.flush()
    return conn


def _get_owned(session: Session, user_id: str, conn_id: str) -> OdooConnection:
    conn = session.query(OdooConnection).filter_by(id=conn_id, user_id=user_id).one_or_none()
    if conn is None:
        raise NoConnection("No such connection on this account.")
    return conn


def _clear_defaults(session: Session, user_id: str) -> None:
    for c in session.query(OdooConnection).filter_by(user_id=user_id, is_default=True).all():
        c.is_default = False


def set_default(session: Session, user_id: str, conn_id: str) -> None:
    conn = _get_owned(session, user_id, conn_id)
    _clear_defaults(session, user_id)
    conn.is_default = True
    session.flush()


def set_writes(session: Session, user_id: str, conn_id: str, allow: bool) -> None:
    _get_owned(session, user_id, conn_id).allow_writes = bool(allow)
    session.flush()


def set_enabled(session: Session, user_id: str, conn_id: str, enabled: bool) -> None:
    _get_owned(session, user_id, conn_id).is_enabled = bool(enabled)
    session.flush()


def remove_connection(session: Session, user_id: str, conn_id: str) -> None:
    """Delete a connection; if it was the default, promote another one."""
    conn = _get_owned(session, user_id, conn_id)
    was_default = conn.is_default
    session.delete(conn)
    session.flush()
    if was_default:
        nxt = (
            session.query(OdooConnection)
            .filter_by(user_id=user_id)
            .order_by(OdooConnection.created_at)
            .first()
        )
        if nxt is not None:
            nxt.is_default = True
            session.flush()


def view(conn: OdooConnection) -> StoredConnectionView:
    try:
        masked = crypto.mask_secret(crypto.decrypt(conn.api_key_encrypted))
    except Exception:
        masked = "(unreadable)"
    return StoredConnectionView(
        id=conn.id,
        label=conn.label,
        odoo_url=conn.odoo_url,
        odoo_db=conn.odoo_db,
        odoo_login=conn.odoo_login,
        allow_writes=conn.allow_writes,
        is_enabled=conn.is_enabled,
        is_default=conn.is_default,
        api_key_masked=masked,
    )


def _to_odoo_conn(conn: OdooConnection) -> OdooConn:
    return OdooConn(
        url=conn.odoo_url,
        db=conn.odoo_db,
        username=conn.odoo_login,
        password=None,
        api_key=crypto.decrypt(conn.api_key_encrypted),
        allow_writes=conn.allow_writes,
        label=conn.label,
        is_default=conn.is_default,
    )


def odoo_conn_for_user(session: Session, user_id: str) -> OdooConn:
    """The default (or only) connection for a user. Single-connection callers."""
    rows = session.query(OdooConnection).filter_by(user_id=user_id).all()
    if not rows:
        raise NoConnection("This account has not connected an Odoo yet.")
    enabled = [c for c in rows if c.is_enabled]
    if not enabled:
        raise ConnectionDisabled("Every connection on this account is disabled.")
    default = next((c for c in enabled if c.is_default), enabled[0])
    return _to_odoo_conn(default)


def tenant_for_user(session: Session, user_id: str) -> Tenant:
    """Build the set of enabled connections for an authenticated user.

    Raises NoConnection if the user never connected an Odoo, and
    ConnectionDisabled if they have connections but every one is turned off.
    """
    rows = session.query(OdooConnection).filter_by(user_id=user_id).all()
    if not rows:
        raise NoConnection("This account has not connected an Odoo yet.")
    enabled = [c for c in rows if c.is_enabled]
    if not enabled:
        raise ConnectionDisabled("Every connection on this account is disabled.")

    connections: dict[str, OdooConn] = {}
    default_label: str | None = None
    for c in enabled:
        oc = _to_odoo_conn(c)
        connections[c.label.lower()] = oc
        if c.is_default:
            default_label = c.label
    if default_label is None:
        default_label = enabled[0].label
    return Tenant(connections=connections, default_label=default_label)
