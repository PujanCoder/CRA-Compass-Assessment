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
    Confidence,
    ConformityRoute,
    CraApplicability,
    CraClassification,
    ReleaseStatus,
    ComplianceStatus,
    IncidentStatus,
    IncidentType,
    JobStatus,
    NotificationType,
    ReportStatus,
    ReportType,
    ReviewStatus,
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

class CraProductCategory(Base, UUIDMixin, TimestampMixin):
    """Annex III / Annex IV category, transcribed verbatim from the Regulation."""

    __tablename__ = "cra_product_categories"
    __table_args__ = (UniqueConstraint("code", name="uq_cra_category_code"),)

    code: Mapped[str] = mapped_column(String(80), nullable=False)
    annex: Mapped[str] = mapped_column(String(10), nullable=False)
    annex_class: Mapped[str | None] = mapped_column(String(10))
    item_number: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String(500), nullable=False)
    keywords: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    source_url: Mapped[str] = mapped_column(String(500), nullable=False)
    document_version: Mapped[str] = mapped_column(String(80), nullable=False)
    last_verified_at: Mapped[date] = mapped_column(Date, nullable=False)


class ProductCraProfile(Base, UUIDMixin, TimestampMixin):
    """Versioned screening record: applicability, classification, conformity route.

    A new row is appended for every re-assessment, so a rejected or superseded
    reading is preserved with the facts it was derived from.
    """

    __tablename__ = "product_cra_profiles"
    __table_args__ = (
        UniqueConstraint("product_id", "version", name="uq_cra_profile_version"),
        Index("ix_cra_profile_org_product", "organisation_id", "product_id", "is_current"),
    )

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    product_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    is_current: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Declared facts.  These are inputs from the manufacturer, not conclusions.
    economic_operator_role: Mapped[str] = mapped_column(String(40), default="manufacturer", nullable=False)
    product_nature: Mapped[str] = mapped_column(String(20), default="software", nullable=False)
    has_data_connection: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    placed_on_eu_market: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    commercial_activity: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    remote_data_processing: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    foss_not_monetised: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    excluded_mdr: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    excluded_ivdr: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    excluded_vehicles: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    excluded_aviation: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    excluded_marine: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    excluded_spare_parts: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    excluded_national_security: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    category_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("cra_product_categories.id", ondelete="SET NULL")
    )
    harmonised_standards_applied: Mapped[bool | None] = mapped_column(Boolean)
    foss_documentation_public: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Derived results, recomputed from the facts above.
    applicability: Mapped[CraApplicability] = mapped_column(
        enum_type(CraApplicability), default=CraApplicability.NEEDS_REVIEW, nullable=False
    )
    classification: Mapped[CraClassification] = mapped_column(
        enum_type(CraClassification), default=CraClassification.NEEDS_REVIEW, nullable=False
    )
    conformity_route: Mapped[ConformityRoute] = mapped_column(
        enum_type(ConformityRoute), default=ConformityRoute.UNDETERMINED, nullable=False
    )
    confidence: Mapped[Confidence] = mapped_column(
        enum_type(Confidence), default=Confidence.LOW, nullable=False
    )
    reasoning: Mapped[list[dict]] = mapped_column(JSONType, default=list, nullable=False)
    open_questions: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    missing_information: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)

    review_status: Mapped[ReviewStatus] = mapped_column(
        enum_type(ReviewStatus), default=ReviewStatus.PENDING, nullable=False
    )
    reviewed_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reviewer_notes: Mapped[str | None] = mapped_column(Text)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))

    source_url: Mapped[str] = mapped_column(String(500), nullable=False)
    source_document_version: Mapped[str] = mapped_column(String(80), nullable=False)

    category: Mapped[CraProductCategory | None] = relationship()


class ReleasePolicy(Base, UUIDMixin, TimestampMixin):
    """Organisation-defined release gate thresholds.  Operational, not legal."""

    __tablename__ = "release_policies"
    __table_args__ = (UniqueConstraint("organisation_id", "name", name="uq_release_policy_name"),)

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    require_sbom: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    require_scanned_sbom: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    max_critical: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_high: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_kev: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    min_requirement_coverage: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    require_no_overdue_remediation: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    require_reviewer_approval: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class ReleaseAssessment(Base, UUIDMixin, TimestampMixin):
    """One evaluation of a product version against a release policy."""

    __tablename__ = "release_assessments"
    __table_args__ = (Index("ix_release_assessment_org_product", "organisation_id", "product_id", "created_at"),)

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    product_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True
    )
    product_version: Mapped[str] = mapped_column(String(100), nullable=False)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("release_policies.id", ondelete="SET NULL")
    )
    status: Mapped[ReleaseStatus] = mapped_column(
        enum_type(ReleaseStatus), default=ReleaseStatus.PENDING_ASSESSMENT, nullable=False
    )
    checks: Mapped[list[dict]] = mapped_column(JSONType, default=list, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    metrics: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    accepted_risks: Mapped[list[dict]] = mapped_column(JSONType, default=list, nullable=False)
    approved_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    approval_notes: Mapped[str | None] = mapped_column(Text)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
