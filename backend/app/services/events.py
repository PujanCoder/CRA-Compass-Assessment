"""Durable security event log.

Events are written to ``security_events`` and streamed to browsers by tailing
that table, so the stream survives restarts, works with several API workers and
never invents activity: an event exists only because a service recorded it.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.enums import SecurityEventType, Severity
from app.models.intelligence import SecurityEvent


def publish_event(
    db: Session,
    *,
    organisation_id: uuid.UUID,
    event_type: SecurityEventType,
    title: str,
    message: str = "",
    severity: Severity = Severity.LOW,
    payload: dict[str, Any] | None = None,
    product_id: uuid.UUID | None = None,
    entity_type: str | None = None,
    entity_id: str | uuid.UUID | None = None,
) -> SecurityEvent:
    event = SecurityEvent(
        organisation_id=organisation_id,
        event_type=event_type,
        severity=severity,
        title=title[:300],
        message=message,
        payload=payload or {},
        product_id=product_id,
        entity_type=entity_type,
        entity_id=str(entity_id)[:80] if entity_id else None,
        created_at=datetime.now(UTC),
    )
    db.add(event)
    db.flush()
    return event


def events_after(
    db: Session,
    *,
    organisation_id: uuid.UUID,
    after_id: uuid.UUID | None = None,
    limit: int = 50,
) -> list[SecurityEvent]:
    query = select(SecurityEvent).where(SecurityEvent.organisation_id == organisation_id)
    anchor = db.get(SecurityEvent, after_id) if after_id is not None else None
    if anchor is not None:
        query = query.where(SecurityEvent.created_at >= anchor.created_at)
    rows = list(
        db.execute(
            query.order_by(SecurityEvent.created_at.asc(), SecurityEvent.id.asc()).limit(limit + 50)
        ).scalars().all()
    )
    if anchor is not None:
        seen_anchor = False
        remaining: list[SecurityEvent] = []
        for row in rows:
            if not seen_anchor:
                if row.id == anchor.id:
                    seen_anchor = True
                continue
            remaining.append(row)
        rows = remaining
    return rows[:limit]


def recent_events(db: Session, *, organisation_id: uuid.UUID, limit: int = 50) -> list[SecurityEvent]:
    return list(
        db.execute(
            select(SecurityEvent)
            .where(SecurityEvent.organisation_id == organisation_id)
            .order_by(SecurityEvent.created_at.desc())
            .limit(limit)
        ).scalars().all()
    )
