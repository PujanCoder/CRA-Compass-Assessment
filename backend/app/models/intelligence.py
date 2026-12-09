"""Risk history, remediation tasks and the security event log.

These tables back the continuous-operations features: every computed product
risk score is kept as a snapshot so trends are real history rather than a
recomputation, remediation work is tracked to closure, and events feed the
live dashboard stream.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDMixin
from app.models.core import enum_type
from app.models.enums import (
    RemediationAction,
    RemediationStatus,
    RiskBand,
    SecurityEventType,
    Severity,
)
from app.models.types import JSONType


class ProductRiskSnapshot(Base, UUIDMixin):
    """Point-in-time product risk score with its full factor breakdown."""

    __tablename__ = "product_risk_snapshots"
    __table_args__ = (
        Index("ix_risk_snapshot_product_time", "product_id", "computed_at"),
        Index("ix_risk_snapshot_org_time", "organisation_id", "computed_at"),
    )

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    product_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True
    )
    score: Mapped[float] = mapped_column(Float, nullable=False)
    band: Mapped[RiskBand] = mapped_column(enum_type(RiskBand), nullable=False)
    factors: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    explanation: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    recommendations: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    vulnerability_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    kev_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    critical_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    unresolved_assessments: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    trigger: Mapped[str] = mapped_column(String(60), default="manual", nullable=False)
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    product = relationship("Product")


class RemediationTask(Base, UUIDMixin, TimestampMixin):
    """Tracked work item for one product/component/vulnerability combination."""

    __tablename__ = "remediation_tasks"
    __table_args__ = (
        UniqueConstraint("dedupe_key", name="uq_remediation_dedupe"),
        Index("ix_remediation_org_status", "organisation_id", "status"),
        Index("ix_remediation_product", "product_id", "status"),
    )

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    product_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True
    )
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    component_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("sbom_components.id", ondelete="SET NULL")
    )
    product_vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("product_vulnerabilities.id", ondelete="SET NULL")
    )
    dedupe_key: Mapped[str] = mapped_column(String(200), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    guidance: Mapped[str] = mapped_column(Text, default="", nullable=False)
    action: Mapped[RemediationAction] = mapped_column(
        enum_type(RemediationAction), default=RemediationAction.UPGRADE, nullable=False
    )
    status: Mapped[RemediationStatus] = mapped_column(
        enum_type(RemediationStatus), default=RemediationStatus.OPEN, nullable=False
    )
    priority: Mapped[Severity] = mapped_column(enum_type(Severity), default=Severity.MEDIUM, nullable=False)
    recommended_version: Mapped[str | None] = mapped_column(String(100))
    installed_version: Mapped[str | None] = mapped_column(String(100))
    source_url: Mapped[str | None] = mapped_column(String(500))
    assigned_to_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verification_note: Mapped[str | None] = mapped_column(Text)
    external_ref: Mapped[str | None] = mapped_column(String(200))
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    product = relationship("Product")
    vulnerability = relationship("Vulnerability")


class SecurityEvent(Base, UUIDMixin):
    """Durable event log; the SSE stream replays from here after a reconnect."""

    __tablename__ = "security_events"
    __table_args__ = (
        Index("ix_security_event_org_time", "organisation_id", "created_at"),
        Index("ix_security_event_type", "event_type"),
    )

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type: Mapped[SecurityEventType] = mapped_column(
        enum_type(SecurityEventType), nullable=False
    )
    severity: Mapped[Severity] = mapped_column(enum_type(Severity), default=Severity.LOW, nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    payload: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    product_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("products.id", ondelete="CASCADE")
    )
    entity_type: Mapped[str | None] = mapped_column(String(60))
    entity_id: Mapped[str | None] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
