"""Append-only audit trail and in-app notification helpers."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.models.compliance import AuditLog, Notification
from app.models.enums import NotificationType, Severity
from app.models.core import User


def record_audit(
    db: Session,
    *,
    organisation_id: uuid.UUID | None,
    actor: User | None,
    action: str,
    entity_type: str | None = None,
    entity_id: str | uuid.UUID | None = None,
    changes: dict[str, Any] | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> AuditLog:
    entry = AuditLog(
        organisation_id=organisation_id,
        actor_id=actor.id if actor else None,
        actor_email=actor.email if actor else None,
        action=action[:120],
        entity_type=entity_type[:80] if entity_type else None,
        entity_id=str(entity_id)[:80] if entity_id else None,
        changes=changes or {},
        ip_address=ip_address[:64] if ip_address else None,
        user_agent=user_agent[:400] if user_agent else None,
        created_at=datetime.now(UTC),
    )
    db.add(entry)
    db.flush()
    return entry


def notify(
    db: Session,
    *,
    organisation_id: uuid.UUID,
    notification_type: NotificationType,
    title: str,
    message: str,
    severity: Severity = Severity.LOW,
    link: str | None = None,
    user_id: uuid.UUID | None = None,
) -> Notification:
    notification = Notification(
        organisation_id=organisation_id,
        user_id=user_id,
        notification_type=notification_type,
        severity=severity,
        title=title[:300],
        message=message,
        link=link,
    )
    db.add(notification)
    db.flush()
    return notification
