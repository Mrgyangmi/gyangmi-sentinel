"""Audit trail writer. Rows are added to the caller's transaction."""

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models import AuditLog

_SENSITIVE_KEYS = ("password", "secret", "token", "totp", "code", "authorization")


def redact(details: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for key, value in details.items():
        if any(s in key.lower() for s in _SENSITIVE_KEYS):
            clean[key] = "[REDACTED]"
        elif isinstance(value, dict):
            clean[key] = redact(value)
        else:
            clean[key] = value
    return clean


def record(
    db: Session,
    *,
    organization_id: uuid.UUID,
    action: str,
    target_type: str,
    target_id: str | uuid.UUID | None = None,
    actor_user_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> AuditLog:
    entry = AuditLog(
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        details=redact(details or {}),
        ip_address=ip_address,
    )
    db.add(entry)
    return entry
