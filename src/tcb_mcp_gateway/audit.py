"""Append-only audit logging of security-relevant events.

Rule: a detail string never contains an API key, password, token or full PII.
Odoo URLs and tool names are fine; credentials are not.
"""

import json

from sqlalchemy.orm import Session

from .models import AuditEvent


def record(
    session: Session,
    event_type: str,
    *,
    user_id: str | None = None,
    client_ip: str | None = None,
    detail: dict | None = None,
) -> None:
    session.add(
        AuditEvent(
            event_type=event_type,
            user_id=user_id,
            client_ip=client_ip,
            detail=json.dumps(detail, default=str) if detail else "",
        )
    )
