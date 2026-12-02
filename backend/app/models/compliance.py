"""CRA compliance, incident reporting, notification, audit and job models."""

from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    Boolean,
    Date,
    DateTime,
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
    ComplianceCategory,
    ComplianceStatus,
    IncidentStatus,
    IncidentType,
    JobStatus,
    NotificationType,
    ReportStatus,
    ReportType,
    Severity,
    VerificationLevel,
)
from app.models.types import JSONType


class ComplianceRequirement(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "compliance_requirements"
    __table_args__ = (UniqueConstraint("requirement_id", name="uq_requirement_key"),)

    requirement_id: Mapped[str] = mapped_column(String(60), nullable=False)
    reference: Mapped[str] = mapped_column(String(120), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    applicability: Mapped[str | None] = mapped_column(Text)
    required_evidence: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    category: Mapped[ComplianceCategory] = mapped_column(
        enum_type(ComplianceCategory), default=ComplianceCategory.LEGAL_REQUIREMENT, nullable=False
    )
    source_reference: Mapped[str] = mapped_column(String(400), nullable=False)
    source_url: Mapped[str | None] = mapped_column(String(1000))
    document_version: Mapped[str | None] = mapped_column(String(80))
    last_verified_at: Mapped[date | None] = mapped_column(Date)
    sort_order: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class ComplianceMapping(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "compliance_mappings"
    __table_args__ = (
        UniqueConstraint("product_id", "requirement_id", name="uq_mapping_product_requirement"),
        Index("ix_mapping_org_status", "organisation_id", "status"),
    )

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    product_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True
    )
    requirement_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("compliance_requirements.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[ComplianceStatus] = mapped_column(
        enum_type(ComplianceStatus), default=ComplianceStatus.NOT_ASSESSED, nullable=False
    )
    notes: Mapped[str | None] = mapped_column(Text)
    evidence_ids: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    assessed_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    assessed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verification_level: Mapped[VerificationLevel] = mapped_column(
        enum_type(VerificationLevel), default=VerificationLevel.NOT_ASSESSED, nullable=False
    )
    responsible_person: Mapped[str | None] = mapped_column(String(200))
    last_reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    requirement: Mapped[ComplianceRequirement] = relationship()


class SecurityIncident(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "security_incidents"
    __table_args__ = (Index("ix_incident_org_status", "organisation_id", "status"),)

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    reference: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    incident_type: Mapped[IncidentType] = mapped_column(
        enum_type(IncidentType), default=IncidentType.VULNERABILITY, nullable=False
    )
    severity: Mapped[Severity] = mapped_column(enum_type(Severity), default=Severity.HIGH, nullable=False)
    status: Mapped[IncidentStatus] = mapped_column(
        enum_type(IncidentStatus), default=IncidentStatus.DRAFT, nullable=False
    )
    vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="SET NULL")
    )
    detected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Moment the manufacturer became aware of the actively exploited vulnerability /
    # severe incident.  This is the Article 14 reporting clock trigger.
    awareness_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    actively_exploited: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    reportable: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    reportability_rationale: Mapped[str | None] = mapped_column(Text)
    corrective_measures: Mapped[str | None] = mapped_column(Text)
    # Date a corrective or mitigating measure became available.  Drives the
    # 14-day final-report clock for an actively exploited vulnerability.
    corrective_measure_available_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    products: Mapped[list[IncidentProduct]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    timeline: Mapped[list[IncidentTimeline]] = relationship(
        back_populates="incident", cascade="all, delete-orphan", order_by="IncidentTimeline.occurred_at"
    )
    reports: Mapped[list[RegulatoryReport]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )


class IncidentProduct(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "incident_products"
    __table_args__ = (UniqueConstraint("incident_id", "product_id", name="uq_incident_product"),)

    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    product_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True
    )
    affected_versions: Mapped[str | None] = mapped_column(String(300))

    incident: Mapped[SecurityIncident] = relationship(back_populates="products")


class IncidentTimeline(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "incident_timeline"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(60), default="note", nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("evidence.id", ondelete="SET NULL"))
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    incident: Mapped[SecurityIncident] = relationship(back_populates="timeline")


class RegulatoryReport(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "regulatory_reports"
    __table_args__ = (Index("ix_report_org_status", "organisation_id", "status"),)

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    report_type: Mapped[ReportType] = mapped_column(enum_type(ReportType), nullable=False)
    status: Mapped[ReportStatus] = mapped_column(
        enum_type(ReportStatus), default=ReportStatus.DRAFT, nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    content: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    submission_reference: Mapped[str | None] = mapped_column(String(200))
    submission_channel: Mapped[str | None] = mapped_column(String(200))
    prepared_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    approved_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    sha256: Mapped[str | None] = mapped_column(String(64))
    superseded_by_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("regulatory_reports.id", ondelete="SET NULL")
    )

    incident: Mapped[SecurityIncident] = relationship(back_populates="reports")


class Notification(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "notifications"
    __table_args__ = (Index("ix_notification_user_read", "user_id", "read_at"),)

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    notification_type: Mapped[NotificationType] = mapped_column(
        enum_type(NotificationType), default=NotificationType.SYSTEM, nullable=False
    )
    severity: Mapped[Severity] = mapped_column(enum_type(Severity), default=Severity.LOW, nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    link: Mapped[str | None] = mapped_column(String(500))
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    email_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuditLog(Base, UUIDMixin):
    """Append-only audit trail.  There is no update or delete path in the app."""

    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_org_created", "organisation_id", "created_at"),)

    organisation_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organisations.id", ondelete="SET NULL"), index=True
    )
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    actor_email: Mapped[str | None] = mapped_column(String(320))
    action: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    entity_type: Mapped[str | None] = mapped_column(String(80))
    entity_id: Mapped[str | None] = mapped_column(String(80))
    changes: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(400))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class IntegrationConfiguration(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "integration_configurations"
    __table_args__ = (UniqueConstraint("organisation_id", "kind", name="uq_integration_org_kind"),)

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kind: Mapped[str] = mapped_column(String(60), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    config: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str | None] = mapped_column(String(40))
    last_error: Mapped[str | None] = mapped_column(Text)


class BackgroundJob(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "background_jobs"
    __table_args__ = (Index("ix_job_org_status", "organisation_id", "status"),)

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kind: Mapped[str] = mapped_column(String(60), nullable=False)
    status: Mapped[JobStatus] = mapped_column(
        enum_type(JobStatus), default=JobStatus.PENDING, nullable=False
    )
    payload: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    result: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class SourceSyncState(Base, UUIDMixin, TimestampMixin):
    """Tracks last successful sync of a vulnerability source (staleness display)."""

    __tablename__ = "source_sync_state"
    __table_args__ = (UniqueConstraint("source", name="uq_source_sync"),)

    source: Mapped[str] = mapped_column(String(40), nullable=False)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str | None] = mapped_column(String(40))
    last_error: Mapped[str | None] = mapped_column(Text)
    record_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)