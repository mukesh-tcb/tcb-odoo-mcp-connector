"""Per-user Odoo credential vault and tenant resolution.

Turns a stored, encrypted ``OdooConnection`` row into the in-memory
``OdooConn`` the connector's seam expects. The decrypted API key lives only for
the lifetime of the request and is never written to a log or returned to the
caller or the model.
"""

from dataclasses import dataclass

from sqlalchemy.orm import Session

from tcb_odoo_mcp.credentials import OdooConn

from . import crypto
from .models import AppUser, OdooConnection


@dataclass
class StoredConnectionView:
    """Non-secret view of a connection, safe to show in UI/logs."""

    label: str
    odoo_url: str
    odoo_db: str
    odoo_login: str | None
    allow_writes: bool
    is_enabled: bool
    api_key_masked: str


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
    """Create or replace this user's Odoo connection, encrypting the API key."""
    conn = session.query(OdooConnection).filter_by(user_id=user.id).one_or_none()
    enc = crypto.encrypt(api_key)
    if conn is None:
        conn = OdooConnection(user_id=user.id)
        session.add(conn)
    conn.label = label
    conn.odoo_url = odoo_url.rstrip("/")
    conn.odoo_db = odoo_db
    conn.odoo_login = odoo_login or None
    conn.api_key_encrypted = enc
    conn.allow_writes = allow_writes
    conn.is_enabled = True
    return conn


def view(conn: OdooConnection) -> StoredConnectionView:
    try:
        masked = crypto.mask_secret(crypto.decrypt(conn.api_key_encrypted))
    except Exception:
        masked = "(unreadable)"
    return StoredConnectionView(
        label=conn.label,
        odoo_url=conn.odoo_url,
        odoo_db=conn.odoo_db,
        odoo_login=conn.odoo_login,
        allow_writes=conn.allow_writes,
        is_enabled=conn.is_enabled,
        api_key_masked=masked,
    )


class ConnectionDisabled(RuntimeError):
    pass


class NoConnection(RuntimeError):
    pass


def odoo_conn_for_user(session: Session, user_id: str) -> OdooConn:
    """Build the per-request OdooConn for an authenticated user.

    Raises NoConnection if the user never connected an Odoo, and
    ConnectionDisabled if an admin turned this tenant off.
    """
    conn = session.query(OdooConnection).filter_by(user_id=user_id).one_or_none()
    if conn is None:
        raise NoConnection("This account has not connected an Odoo yet.")
    if not conn.is_enabled:
        raise ConnectionDisabled("This connection is disabled.")
    api_key = crypto.decrypt(conn.api_key_encrypted)
    return OdooConn(
        url=conn.odoo_url,
        db=conn.odoo_db,
        username=conn.odoo_login,
        password=None,
        api_key=api_key,
        allow_writes=conn.allow_writes,
    )
