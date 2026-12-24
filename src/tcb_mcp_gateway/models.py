"""Database models.

- ``AppUser``   - a human who logs into the onboarding site.
- ``OdooConnection`` - that user's own Odoo, with the API key encrypted at rest.
- ``OAuth2Client`` / ``OAuth2AuthorizationCode`` / ``OAuth2Token`` - the OAuth
  2.1 authorization server state (Authlib SQLAlchemy mixins).
- ``AuditEvent`` - one row per security-relevant action.

Tenant isolation rule: every lookup of an Odoo connection or token is scoped to
the owning ``user_id``; nothing is fetched by a client-supplied id alone.
"""

import datetime as dt
import uuid

from authlib.integrations.sqla_oauth2 import (
    OAuth2AuthorizationCodeMixin,
    OAuth2ClientMixin,
    OAuth2TokenMixin,
)
from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class AppUser(Base):
    __tablename__ = "app_user"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

    # One account can hold several Odoo instances; exactly one is the default.
    connections: Mapped[list["OdooConnection"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )

    # Authlib's save_token helper calls this to tie a token to its owner.
    def get_user_id(self) -> str:
        return self.id


class OdooConnection(Base):
    """One tenant's Odoo credentials. The API key is stored encrypted."""

    __tablename__ = "odoo_connection"
    # A user may have several instances, but each label is unique within the
    # account so the AI client can pick one unambiguously by name.
    __table_args__ = (
        UniqueConstraint("user_id", "label", name="uq_odoo_connection_user_label"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(
        ForeignKey("app_user.id", ondelete="CASCADE"), index=True
    )
    label: Mapped[str] = mapped_column(String(120), default="My Odoo")
    odoo_url: Mapped[str] = mapped_column(String(500))
    odoo_db: Mapped[str] = mapped_column(String(200))
    odoo_login: Mapped[str | None] = mapped_column(String(320), nullable=True)
    api_key_encrypted: Mapped[bytes] = mapped_column(LargeBinary)
    allow_writes: Mapped[bool] = mapped_column(Boolean, default=False)
    # The default instance used when a tool call does not name one. Exactly one
    # of a user's connections has this set (enforced in the vault helpers).
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)
    # Per-connection off-switch: when false, this instance's MCP calls are refused.
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )

    user: Mapped[AppUser] = relationship(back_populates="connections")


class OAuth2Client(Base, OAuth2ClientMixin):
    __tablename__ = "oauth2_client"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # Owner of a dynamically registered client (may be null for pre-auth DCR).
    user_id: Mapped[str | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="CASCADE"), nullable=True
    )


class OAuth2AuthorizationCode(Base, OAuth2AuthorizationCodeMixin):
    __tablename__ = "oauth2_code"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"))


class OAuth2Token(Base, OAuth2TokenMixin):
    __tablename__ = "oauth2_token"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"), index=True)


class AuditEvent(Base):
    """Security-relevant events. Never contains secrets or full PII."""

    __tablename__ = "audit_event"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    ts: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    user_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(60), index=True)
    detail: Mapped[str] = mapped_column(Text, default="")
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
