"""Vulnerability intelligence, assessment, VEX and evidence models."""

from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDMixin
from app.models.core import enum_type
from app.models.enums import (
    AssessmentStatus,
    Confidence,
    EvidenceType,
    EvidenceVerification,
    ReachabilityLevel,
    ReviewStatus,
    Severity,
    VEXFormat,
    VEXStatus,
)
from app.models.types import JSONType


class Vulnerability(Base, UUIDMixin, TimestampMixin):
    """Normalised vulnerability record, deduplicated across sources."""

    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("canonical_id", name="uq_vulnerability_canonical"),
        Index("ix_vulnerability_severity", "severity"),
        Index("ix_vulnerability_kev", "is_known_exploited"),
    )

    canonical_id: Mapped[str] = mapped_column(String(120), nullable=False)
    cve_id: Mapped[str | None] = mapped_column(String(40), index=True)
    ghsa_id: Mapped[str | None] = mapped_column(String(40), index=True)
    osv_id: Mapped[str | None] = mapped_column(String(120), index=True)
    summary: Mapped[str | None] = mapped_column(String(500))
    details: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(
        enum_type(Severity), default=Severity.UNKNOWN, nullable=False
    )
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str | None] = mapped_column(String(300))
    cvss_version: Mapped[str | None] = mapped_column(String(10))
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    primary_source: Mapped[str | None] = mapped_column(String(40))
    aliases: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    references: Mapped[list[dict]] = mapped_column(JSONType, default=list, nullable=False)
    is_known_exploited: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    kev_due_date: Mapped[date | None] = mapped_column(Date)
    kev_required_action: Mapped[str | None] = mapped_column(Text)
    epss_score: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    epss_date: Mapped[date | None] = mapped_column(Date)
    affected_packages: Mapped[list[dict]] = mapped_column(JSONType, default=list, nullable=False)
    fixed_versions: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    data_sources: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    source_records: Mapped[list[VulnerabilitySourceRecord]] = relationship(
        back_populates="vulnerability", cascade="all, delete-orphan"
    )


class VulnerabilitySourceRecord(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "vulnerability_source_records"
    __table_args__ = (UniqueConstraint("source", "source_id", name="uq_source_record"),)

    vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True
    )
    source: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    source_id: Mapped[str] = mapped_column(String(120), nullable=False)
    raw: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    payload_hash: Mapped[str | None] = mapped_column(String(64))
    fetched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    vulnerability: Mapped[Vulnerability | None] = relationship(back_populates="source_records")


class VulnerabilityCache(Base, UUIDMixin, TimestampMixin):
    """Cached upstream responses so the platform works offline."""

    __tablename__ = "vulnerability_cache"
    __table_args__ = (UniqueConstraint("source", "cache_key", name="uq_cache_key"),)

    source: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    cache_key: Mapped[str] = mapped_column(String(600), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ProductVulnerability(Base, UUIDMixin, TimestampMixin):
    """A component/vulnerability match scoped to a product."""

    __tablename__ = "product_vulnerabilities"
    __table_args__ = (
        UniqueConstraint("component_id", "vulnerability_id", name="uq_component_vulnerability"),
        Index("ix_pv_org_product", "organisation_id", "product_id"),
    )

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    product_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True
    )
    sbom_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("sboms.id", ondelete="CASCADE"), nullable=False)
    component_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sbom_components.id", ondelete="CASCADE"), nullable=False, index=True
    )
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    matched_range: Mapped[str | None] = mapped_column(String(300))
    installed_version: Mapped[str | None] = mapped_column(String(150))
    fixed_version: Mapped[str | None] = mapped_column(String(150))
    status: Mapped[str] = mapped_column(String(40), default="open", nullable=False)
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    vulnerability: Mapped[Vulnerability] = relationship()


class ExploitabilityAssessment(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "exploitability_assessments"
    __table_args__ = (
        Index("ix_assessment_org_product", "organisation_id", "product_id"),
        Index("ix_assessment_review", "review_status"),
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
    status: Mapped[AssessmentStatus] = mapped_column(enum_type(AssessmentStatus), nullable=False)
    confidence: Mapped[Confidence] = mapped_column(
        enum_type(Confidence), default=Confidence.UNKNOWN, nullable=False
    )
    reachability: Mapped[ReachabilityLevel] = mapped_column(
        enum_type(ReachabilityLevel), default=ReachabilityLevel.UNKNOWN, nullable=False
    )
    reasoning: Mapped[str] = mapped_column(Text, default="", nullable=False)
    factors: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    evidence_refs: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    source_refs: Mapped[list[dict]] = mapped_column(JSONType, default=list, nullable=False)
    analyst_notes: Mapped[str | None] = mapped_column(Text)
    assessed_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    assessed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reviewer_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    review_status: Mapped[ReviewStatus] = mapped_column(
        enum_type(ReviewStatus), default=ReviewStatus.PENDING, nullable=False
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_comment: Mapped[str | None] = mapped_column(Text)

    vulnerability: Mapped[Vulnerability] = relationship()
    component = relationship("SBOMComponent")


class VEXStatement(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "vex_statements"
    __table_args__ = (Index("ix_vex_org_product", "organisation_id", "product_id"),)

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
    status: Mapped[VEXStatus] = mapped_column(enum_type(VEXStatus), nullable=False)
    justification: Mapped[str | None] = mapped_column(String(80))
    impact_statement: Mapped[str | None] = mapped_column(Text)
    action_statement: Mapped[str | None] = mapped_column(Text)
    output_format: Mapped[VEXFormat] = mapped_column(
        enum_type(VEXFormat), default=VEXFormat.CYCLONEDX, nullable=False
    )
    version: Mapped[str] = mapped_column(String(20), default="1", nullable=False)
    author: Mapped[str | None] = mapped_column(String(200))
    document: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    reviewed_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    vulnerability: Mapped[Vulnerability] = relationship()


class Evidence(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "evidence"
    __table_args__ = (
        Index("ix_evidence_org_product", "organisation_id", "product_id"),
        Index("ix_evidence_type", "evidence_type"),
    )

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    product_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("products.id", ondelete="CASCADE"), index=True
    )
    evidence_type: Mapped[EvidenceType] = mapped_column(enum_type(EvidenceType), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    source: Mapped[str] = mapped_column(String(200), nullable=False)
    source_url: Mapped[str | None] = mapped_column(String(1000))
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    collection_method: Mapped[str] = mapped_column(String(120), default="manual", nullable=False)
    content: Mapped[str | None] = mapped_column(Text)
    storage_path: Mapped[str | None] = mapped_column(String(500))
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    size_bytes: Mapped[int] = mapped_column(default=0, nullable=False)
    content_type: Mapped[str] = mapped_column(String(120), default="text/plain", nullable=False)
    related_vulnerability_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="SET NULL"), index=True
    )
    related_assessment_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("exploitability_assessments.id", ondelete="SET NULL")
    )
    related_incident_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("security_incidents.id", ondelete="SET NULL")
    )
    metadata_extra: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    verification_status: Mapped[EvidenceVerification] = mapped_column(
        enum_type(EvidenceVerification), default=EvidenceVerification.UNVERIFIED, nullable=False
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))