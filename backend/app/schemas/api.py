"""Pydantic request/response schemas for the versioned API."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.enums import (
    AssessmentStatus,
    ComplianceCategory,
    ComplianceStatus,
    ConformityRoute,
    CraApplicability,
    CraClassification,
    Confidence,
    EvidenceType,
    EvidenceVerification,
    IncidentStatus,
    IncidentType,
    MembershipStatus,
    NotificationType,
    ProductCriticality,
    ProductStatus,
    ReachabilityLevel,
    ReleaseStatus,
    ReportStatus,
    ReportType,
    ReviewStatus,
    Role,
    SBOMFormat,
    Severity,
    VEXFormat,
    VEXStatus,
    VerificationLevel,
)

T = TypeVar("T")


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------------------------------------------------------------------------
# Request-model helpers
# ---------------------------------------------------------------------------
class BlankStringsToNone(BaseModel):
    """Treat an untouched HTML form input ("") as an absent value.

    Browsers submit every enabled input, so an empty optional text box arrives
    as "" instead of null.  Without this, optional columns store "" and later
    look like real values in exports and evidence records.
    """

    @field_validator("*", mode="before")
    @classmethod
    def _blank_string_is_none(cls, value: Any) -> Any:
        return None if isinstance(value, str) and not value.strip() else value


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int
    pages: int


class MessageResponse(BaseModel):
    message: str


# ---------------------------------------------------------------------------
# Auth and organisation
# ---------------------------------------------------------------------------
class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=200)
    full_name: str = Field(min_length=2, max_length=200)
    organisation_name: str | None = Field(default=None, max_length=200)

    @field_validator("email")
    @classmethod
    def _lower(cls, value: str) -> str:
        return value.lower()


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=200)
    organisation_id: uuid.UUID | None = None

    @field_validator("email")
    @classmethod
    def _lower(cls, value: str) -> str:
        return value.lower()


class UserOut(ORMModel):
    id: uuid.UUID
    email: str
    full_name: str
    is_active: bool
    is_superadmin: bool
    last_login_at: datetime | None = None
    created_at: datetime


class OrganisationOut(ORMModel):
    id: uuid.UUID
    name: str
    slug: str
    description: str | None = None
    created_at: datetime


class MembershipOut(ORMModel):
    id: uuid.UUID
    organisation_id: uuid.UUID
    user_id: uuid.UUID | None
    role: Role
    status: MembershipStatus
    invited_email: str | None = None
    joined_at: datetime | None = None


class MeResponse(BaseModel):
    user: UserOut
    organisation: OrganisationOut | None
    role: Role | None
    memberships: list[MembershipOut]
    organisations: list[OrganisationOut]
    csrf_token: str


class SessionOut(ORMModel):
    id: uuid.UUID
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    ip_address: str | None
    user_agent: str | None


class OrganisationCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=2000)


class OrganisationUpdate(BlankStringsToNone):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=2000)


class InviteRequest(BaseModel):
    email: EmailStr
    role: Role = Role.VIEWER

    @field_validator("role")
    @classmethod
    def _no_super(cls, value: Role) -> Role:
        if value is Role.SUPER_ADMIN:
            raise ValueError("Super admin cannot be granted through an invitation")
        return value


class InviteResponse(BaseModel):
    membership: MembershipOut
    invite_token: str | None = Field(
        default=None,
        description="Returned only when email delivery is disabled, so an admin can pass it on.",
    )


class AcceptInviteRequest(BaseModel):
    token: str = Field(min_length=10, max_length=300)
    password: str | None = Field(default=None, min_length=10, max_length=200)
    full_name: str | None = Field(default=None, min_length=2, max_length=200)


class MembershipUpdate(BaseModel):
    role: Role


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str = Field(min_length=10, max_length=300)
    new_password: str = Field(min_length=10, max_length=200)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=10, max_length=200)


class TokenResponse(BaseModel):
    access_token: str | None = None
    csrf_token: str | None = None
    token_type: str = "bearer"
    expires_at: datetime
    user: UserOut
    organisation: OrganisationOut | None = None
    role: Role | None = None


# ---------------------------------------------------------------------------
# Products
# ---------------------------------------------------------------------------
class ProductCreate(BlankStringsToNone):
    name: str = Field(min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=10000)
    manufacturer: str | None = Field(default=None, max_length=200)
    version: str = Field(default="1.0.0", min_length=1, max_length=100)
    category: str | None = Field(default=None, max_length=120)
    release_date: date | None = None
    development_environment: str | None = Field(default=None, max_length=200)
    operating_systems: list[str] = Field(default_factory=list, max_length=30)
    deployment_model: str | None = Field(default=None, max_length=120)
    technical_contact: EmailStr | None = None
    criticality: ProductCriticality = ProductCriticality.MEDIUM
    internet_exposed: bool = False


class ProductUpdate(BlankStringsToNone):
    name: str | None = Field(default=None, min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=10000)
    manufacturer: str | None = Field(default=None, max_length=200)
    version: str | None = Field(default=None, min_length=1, max_length=100)
    category: str | None = Field(default=None, max_length=120)
    release_date: date | None = None
    development_environment: str | None = Field(default=None, max_length=200)
    operating_systems: list[str] | None = Field(default=None, max_length=30)
    deployment_model: str | None = Field(default=None, max_length=120)
    technical_contact: EmailStr | None = None
    status: ProductStatus | None = None
    criticality: ProductCriticality | None = None
    internet_exposed: bool | None = None


class ProductOut(ORMModel):
    id: uuid.UUID
    organisation_id: uuid.UUID
    name: str
    description: str | None
    manufacturer: str | None
    version: str
    category: str | None
    release_date: date | None
    development_environment: str | None
    operating_systems: list[str]
    deployment_model: str | None
    technical_contact: str | None
    status: ProductStatus
    criticality: ProductCriticality = ProductCriticality.MEDIUM
    internet_exposed: bool = False
    created_at: datetime
    updated_at: datetime
    sbom_count: int = 0
    vulnerability_count: int = 0
    critical_count: int = 0
    open_assessments: int = 0


class ProductVersionCreate(BlankStringsToNone):
    version: str = Field(min_length=1, max_length=100)
    release_date: date | None = None
    notes: str | None = Field(default=None, max_length=5000)
    is_current: bool = False


class ProductVersionOut(ORMModel):
    id: uuid.UUID
    product_id: uuid.UUID
    version: str
    release_date: date | None
    notes: str | None
    is_current: bool
    created_at: datetime


class ProductHistoryEntry(BaseModel):
    id: uuid.UUID
    action: str
    actor_email: str | None
    created_at: datetime
    changes: dict[str, Any]


# ---------------------------------------------------------------------------
# SBOM
# ---------------------------------------------------------------------------
class ComponentOut(ORMModel):
    id: uuid.UUID
    name: str
    version: str | None
    purl: str | None
    ecosystem: str | None
    supplier: str | None
    licenses: list[str]
    hashes: dict[str, str]
    component_type: str | None
    scope: str | None
    is_direct: bool = True


class DependencyOut(BaseModel):
    from_component_id: uuid.UUID | None
    to_component_id: uuid.UUID
    relationship_type: str


class SBOMOut(ORMModel):
    id: uuid.UUID
    organisation_id: uuid.UUID
    product_id: uuid.UUID
    format: SBOMFormat
    spec_version: str | None
    serial_number: str | None
    filename: str | None
    sha256: str
    size_bytes: int
    status: str
    source: str
    tool: str | None
    tool_version: str | None
    component_count: int
    error: str | None
    metadata_extra: dict[str, Any]
    created_at: datetime
    parsed_at: datetime | None
    scanned_at: datetime | None = None


class SBOMDetail(SBOMOut):
    dependencies: list[DependencyOut] = Field(default_factory=list)


class GenerateSBOMRequest(BaseModel):
    tool: str = Field(default="syft", pattern="^(syft|cdxgen)$")
    target_type: str = Field(default="directory", pattern="^(directory|file|image)$")
    target: str = Field(min_length=1, max_length=500)
    project_type: str | None = Field(default=None, max_length=40)


class GenerateSBOMResponse(BaseModel):
    sbom: SBOMOut
    generation: dict[str, Any]
    warnings: list[str] = Field(default_factory=list)


class ToolStatusOut(BaseModel):
    name: str
    available: bool
    path: str | None
    version: str | None
    install_hint: str


# ---------------------------------------------------------------------------
# Vulnerabilities
# ---------------------------------------------------------------------------
class VulnerabilityOut(ORMModel):
    id: uuid.UUID
    canonical_id: str
    cve_id: str | None
    ghsa_id: str | None
    osv_id: str | None
    summary: str | None
    details: str | None
    severity: Severity
    cvss_score: float | None
    cvss_vector: str | None
    cvss_version: str | None
    published_at: datetime | None
    modified_at: datetime | None
    primary_source: str | None
    aliases: list[str]
    references: list[dict]
    is_known_exploited: bool
    kev_due_date: date | None
    kev_required_action: str | None
    epss_score: float | None
    epss_percentile: float | None
    epss_date: date | None
    fixed_versions: list[str]
    data_sources: list[str]
    affected_packages: list[dict]
    last_synced_at: datetime | None


class VulnerabilityDetail(VulnerabilityOut):
    source_records: list[dict[str, Any]] = Field(default_factory=list)
    product_matches: list[dict[str, Any]] = Field(default_factory=list)
    assessments: list[dict[str, Any]] = Field(default_factory=list)


class ProductVulnerabilityOut(BaseModel):
    id: uuid.UUID
    product_id: uuid.UUID
    component_id: uuid.UUID
    vulnerability_id: uuid.UUID
    component_name: str | None = None
    component_version: str | None = None
    vulnerability: VulnerabilityOut | None = None
    matched_range: str | None
    installed_version: str | None
    fixed_version: str | None
    status: str
    first_seen_at: datetime | None
    last_seen_at: datetime | None


class SyncRequest(BaseModel):
    sbom_id: uuid.UUID | None = None
    include_nvd: bool = True


class SyncResultOut(BaseModel):
    sbom_id: uuid.UUID
    report: dict[str, Any]


# ---------------------------------------------------------------------------
# Assessments and VEX
# ---------------------------------------------------------------------------
class AssessmentCreate(BlankStringsToNone):
    product_id: uuid.UUID
    vulnerability_id: uuid.UUID
    component_id: uuid.UUID | None = None
    status: AssessmentStatus
    confidence: Confidence = Confidence.UNKNOWN
    reachability: ReachabilityLevel = ReachabilityLevel.UNKNOWN
    reasoning: str = Field(min_length=10, max_length=20000)
    analyst_notes: str | None = Field(default=None, max_length=20000)
    evidence_refs: list[str] = Field(default_factory=list, max_length=100)
    source_refs: list[dict[str, Any]] = Field(default_factory=list, max_length=100)


class AssessmentUpdate(BlankStringsToNone):
    status: AssessmentStatus | None = None
    confidence: Confidence | None = None
    reachability: ReachabilityLevel | None = None
    reasoning: str | None = Field(default=None, min_length=10, max_length=20000)
    analyst_notes: str | None = Field(default=None, max_length=20000)
    evidence_refs: list[str] | None = Field(default=None, max_length=100)


class AssessmentReviewRequest(BaseModel):
    decision: ReviewStatus
    comment: str | None = Field(default=None, max_length=5000)

    @field_validator("decision")
    @classmethod
    def _review_decision(cls, value: ReviewStatus) -> ReviewStatus:
        if value not in {ReviewStatus.APPROVED, ReviewStatus.REJECTED, ReviewStatus.CHANGES_REQUESTED}:
            raise ValueError("Decision must be approved, rejected or changes_requested")
        return value


class AssessmentOut(ORMModel):
    id: uuid.UUID
    organisation_id: uuid.UUID
    product_id: uuid.UUID
    vulnerability_id: uuid.UUID
    component_id: uuid.UUID | None
    status: AssessmentStatus
    confidence: Confidence
    reachability: ReachabilityLevel
    reasoning: str
    factors: dict[str, Any]
    evidence_refs: list[str]
    source_refs: list[dict]
    analyst_notes: str | None
    review_status: ReviewStatus
    review_comment: str | None
    assessed_by_id: uuid.UUID | None
    assessed_at: datetime | None
    reviewer_id: uuid.UUID | None
    reviewed_at: datetime | None
    created_at: datetime
    updated_at: datetime
    vulnerability_identifier: str | None = None
    product_name: str | None = None


class VEXCreate(BlankStringsToNone):
    product_id: uuid.UUID
    vulnerability_id: uuid.UUID
    component_id: uuid.UUID | None = None
    status: VEXStatus
    justification: str | None = Field(default=None, max_length=80)
    impact_statement: str | None = Field(default=None, max_length=10000)
    action_statement: str | None = Field(default=None, max_length=10000)
    output_format: VEXFormat = VEXFormat.CYCLONEDX
    author: str | None = Field(default=None, max_length=200)


class VEXUpdate(BlankStringsToNone):
    status: VEXStatus | None = None
    justification: str | None = Field(default=None, max_length=80)
    impact_statement: str | None = Field(default=None, max_length=10000)
    action_statement: str | None = Field(default=None, max_length=10000)
    author: str | None = Field(default=None, max_length=200)


class VEXOut(ORMModel):
    id: uuid.UUID
    organisation_id: uuid.UUID
    product_id: uuid.UUID
    vulnerability_id: uuid.UUID
    component_id: uuid.UUID | None
    status: VEXStatus
    justification: str | None
    impact_statement: str | None
    action_statement: str | None
    output_format: VEXFormat
    version: str
    author: str | None
    document: dict[str, Any]
    created_at: datetime
    updated_at: datetime
    vulnerability_identifier: str | None = None


class VEXExportRequest(BaseModel):
    output_format: VEXFormat | None = None


class VEXValidationOut(BaseModel):
    valid: bool
    error: str | None
    document: dict[str, Any]


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------
class EvidenceCreate(BlankStringsToNone):
    evidence_type: EvidenceType
    title: str = Field(min_length=3, max_length=300)
    source: str = Field(min_length=2, max_length=200)
    source_url: str | None = Field(default=None, max_length=1000)
    content: str = Field(min_length=1, max_length=1_000_000)
    product_id: uuid.UUID | None = None
    related_vulnerability_id: uuid.UUID | None = None
    related_assessment_id: uuid.UUID | None = None
    related_incident_id: uuid.UUID | None = None
    collection_method: str = Field(default="manual", max_length=120)
    content_type: str = Field(default="text/plain", max_length=120)
    metadata_extra: dict[str, Any] = Field(default_factory=dict)


class EvidenceOut(ORMModel):
    id: uuid.UUID
    organisation_id: uuid.UUID
    product_id: uuid.UUID | None
    evidence_type: EvidenceType
    title: str
    source: str
    source_url: str | None
    collected_at: datetime
    collection_method: str
    content: str | None
    sha256: str
    size_bytes: int
    content_type: str
    related_vulnerability_id: uuid.UUID | None
    related_assessment_id: uuid.UUID | None
    related_incident_id: uuid.UUID | None
    metadata_extra: dict[str, Any]
    verification_status: EvidenceVerification
    verified_at: datetime | None = None
    created_at: datetime


class EvidenceVerifyOut(BaseModel):
    evidence_id: uuid.UUID
    intact: bool
    stored_sha256: str
    computed_sha256: str
    verification_status: EvidenceVerification
    verified_at: datetime | None = None


# ---------------------------------------------------------------------------
# Compliance
# ---------------------------------------------------------------------------
class RequirementOut(ORMModel):
    id: uuid.UUID
    requirement_id: str
    reference: str
    title: str
    description: str
    applicability: str | None
    required_evidence: list[str]
    category: ComplianceCategory
    source_reference: str
    source_url: str | None
    document_version: str | None
    last_verified_at: date | None
    sort_order: int


class ComplianceMappingOut(ORMModel):
    id: uuid.UUID
    product_id: uuid.UUID
    requirement_id: uuid.UUID
    status: ComplianceStatus
    notes: str | None
    evidence_ids: list[str]
    assessed_at: datetime | None
    verification_level: VerificationLevel = VerificationLevel.NOT_ASSESSED
    responsible_person: str | None = None
    last_reviewed_at: datetime | None = None
    updated_at: datetime
    requirement: RequirementOut | None = None


class ComplianceMappingUpdate(BaseModel):
    status: ComplianceStatus
    notes: str | None = Field(default=None, max_length=10000)
    evidence_ids: list[str] = Field(default_factory=list, max_length=100)
    verification_level: VerificationLevel | None = None
    responsible_person: str | None = Field(default=None, max_length=200)


class ProductComplianceOut(BaseModel):
    product_id: uuid.UUID
    summary: dict[str, int]
    mappings: list[ComplianceMappingOut]
    disclaimer: str


# ---------------------------------------------------------------------------
# Incidents and reports
# ---------------------------------------------------------------------------
class IncidentCreate(BlankStringsToNone):
    title: str = Field(min_length=3, max_length=300)
    description: str = Field(min_length=10, max_length=20000)
    incident_type: IncidentType = IncidentType.VULNERABILITY
    severity: Severity = Severity.HIGH
    vulnerability_id: uuid.UUID | None = None
    product_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)
    detected_at: datetime | None = None
    awareness_at: datetime | None = None
    actively_exploited: bool = False
    reportable: bool = False
    reportability_rationale: str | None = Field(default=None, max_length=10000)
    corrective_measures: str | None = Field(default=None, max_length=20000)
    corrective_measure_available_at: datetime | None = None


class IncidentUpdate(BlankStringsToNone):
    title: str | None = Field(default=None, min_length=3, max_length=300)
    description: str | None = Field(default=None, min_length=10, max_length=20000)
    severity: Severity | None = None
    status: IncidentStatus | None = None
    detected_at: datetime | None = None
    awareness_at: datetime | None = None
    actively_exploited: bool | None = None
    reportable: bool | None = None
    reportability_rationale: str | None = Field(default=None, max_length=10000)
    corrective_measures: str | None = Field(default=None, max_length=20000)
    corrective_measure_available_at: datetime | None = None


class TimelineCreate(BlankStringsToNone):
    event_type: str = Field(default="note", max_length=60)
    title: str = Field(min_length=3, max_length=300)
    description: str | None = Field(default=None, max_length=10000)
    occurred_at: datetime
    evidence_id: uuid.UUID | None = None


class TimelineOut(ORMModel):
    id: uuid.UUID
    event_type: str
    title: str
    description: str | None
    occurred_at: datetime
    evidence_id: uuid.UUID | None
    created_at: datetime


class IncidentProductOut(ORMModel):
    id: uuid.UUID
    product_id: uuid.UUID
    affected_versions: str | None


class IncidentOut(ORMModel):
    id: uuid.UUID
    organisation_id: uuid.UUID
    reference: str
    title: str
    description: str
    incident_type: IncidentType
    severity: Severity
    status: IncidentStatus
    vulnerability_id: uuid.UUID | None
    detected_at: datetime | None
    awareness_at: datetime | None
    actively_exploited: bool
    reportable: bool
    reportability_rationale: str | None
    corrective_measures: str | None
    corrective_measure_available_at: datetime | None
    closed_at: datetime | None
    created_at: datetime
    updated_at: datetime
    products: list[IncidentProductOut] = Field(default_factory=list)
    deadlines: list[dict[str, Any]] = Field(default_factory=list)
    report_count: int = 0


class IncidentDetail(IncidentOut):
    timeline: list[TimelineOut] = Field(default_factory=list)
    reports: list["ReportOut"] = Field(default_factory=list)


class ReportCreate(BaseModel):
    report_type: ReportType
    due_at: datetime | None = None


class ReportTransition(BaseModel):
    status: ReportStatus
    comment: str | None = Field(default=None, max_length=5000)


class ReportSubmit(BaseModel):
    submission_reference: str = Field(min_length=1, max_length=200)
    submission_channel: str = Field(default="ENISA single reporting platform", max_length=200)
    submitted_at: datetime | None = None


class ReportOut(ORMModel):
    id: uuid.UUID
    organisation_id: uuid.UUID
    incident_id: uuid.UUID
    report_type: ReportType
    status: ReportStatus
    version: int
    content: dict[str, Any]
    due_at: datetime | None
    submitted_at: datetime | None
    submission_reference: str | None
    submission_channel: str | None
    approved_at: datetime | None
    sha256: str | None
    created_at: datetime
    updated_at: datetime


# ---------------------------------------------------------------------------
# Notifications, audit, integrations, jobs
# ---------------------------------------------------------------------------
class NotificationOut(ORMModel):
    id: uuid.UUID
    notification_type: NotificationType
    severity: Severity
    title: str
    message: str
    link: str | None
    read_at: datetime | None
    created_at: datetime


class AuditLogOut(ORMModel):
    id: uuid.UUID
    organisation_id: uuid.UUID | None
    actor_id: uuid.UUID | None
    actor_email: str | None
    action: str
    entity_type: str | None
    entity_id: str | None
    changes: dict[str, Any]
    ip_address: str | None
    created_at: datetime


class IntegrationOut(ORMModel):
    id: uuid.UUID
    kind: str
    enabled: bool
    config: dict[str, Any]
    last_checked_at: datetime | None
    last_status: str | None
    last_error: str | None
    updated_at: datetime


class IntegrationUpdate(BaseModel):
    enabled: bool | None = None
    config: dict[str, Any] | None = None


class JobOut(ORMModel):
    id: uuid.UUID
    kind: str
    status: str
    progress: int
    payload: dict[str, Any]
    result: dict[str, Any]
    error: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime


IncidentDetail.model_rebuild()


# ---------------------------------------------------------------------------
# CRA applicability, classification and the release gate
# ---------------------------------------------------------------------------


class CraCategoryOut(ORMModel):
    id: uuid.UUID
    code: str
    annex: str
    annex_class: str | None
    item_number: int
    name: str
    source_url: str
    document_version: str
    last_verified_at: date


class CraProfileFacts(BaseModel):
    """Declared inputs.  The API never infers these from the product record."""

    economic_operator_role: str = Field(default="manufacturer", pattern="^(manufacturer|importer|distributor|oss_steward)$")
    product_nature: str = Field(default="software", pattern="^(software|hardware|combined)$")
    has_data_connection: bool = True
    placed_on_eu_market: bool = True
    commercial_activity: bool = True
    remote_data_processing: bool = False
    foss_not_monetised: bool = False
    excluded_mdr: bool = False
    excluded_ivdr: bool = False
    excluded_vehicles: bool = False
    excluded_aviation: bool = False
    excluded_marine: bool = False
    excluded_spare_parts: bool = False
    excluded_national_security: bool = False
    category_id: uuid.UUID | None = None
    harmonised_standards_applied: bool | None = None
    foss_documentation_public: bool = False
    notes: str | None = Field(default=None, max_length=5000)


class CraProfileOut(ORMModel):
    id: uuid.UUID
    product_id: uuid.UUID
    version: int
    is_current: bool
    economic_operator_role: str
    product_nature: str
    has_data_connection: bool
    placed_on_eu_market: bool
    commercial_activity: bool
    remote_data_processing: bool
    foss_not_monetised: bool
    excluded_mdr: bool
    excluded_ivdr: bool
    excluded_vehicles: bool
    excluded_aviation: bool
    excluded_marine: bool
    excluded_spare_parts: bool
    excluded_national_security: bool
    category_id: uuid.UUID | None
    harmonised_standards_applied: bool | None
    foss_documentation_public: bool
    applicability: CraApplicability
    classification: CraClassification
    conformity_route: ConformityRoute
    confidence: Confidence
    reasoning: list[dict[str, Any]]
    open_questions: list[str]
    missing_information: list[str]
    review_status: ReviewStatus
    reviewed_at: datetime | None
    reviewer_notes: str | None
    source_url: str
    source_document_version: str
    created_at: datetime
    category: CraCategoryOut | None = None


class CraProfileReview(BaseModel):
    decision: ReviewStatus
    notes: str | None = Field(default=None, max_length=5000)


class CraProfilePage(BaseModel):
    current: CraProfileOut | None
    history: list[CraProfileOut]
    disclaimer: str


class ReleasePolicyIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    is_default: bool = False
    require_sbom: bool = True
    require_scanned_sbom: bool = True
    max_critical: int = Field(default=0, ge=0, le=100000)
    max_high: int = Field(default=0, ge=0, le=100000)
    max_kev: int = Field(default=0, ge=0, le=100000)
    min_requirement_coverage: int = Field(default=0, ge=0, le=100)
    require_no_overdue_remediation: bool = True
    require_reviewer_approval: bool = True


class ReleasePolicyOut(ORMModel):
    id: uuid.UUID
    name: str
    description: str | None
    is_default: bool
    require_sbom: bool
    require_scanned_sbom: bool
    max_critical: int
    max_high: int
    max_kev: int
    min_requirement_coverage: int
    require_no_overdue_remediation: bool
    require_reviewer_approval: bool
    created_at: datetime


class ReleaseAssessmentIn(BaseModel):
    product_version: str = Field(min_length=1, max_length=100)
    policy_id: uuid.UUID | None = None
    accepted_risks: list[dict[str, Any]] = Field(default_factory=list, max_length=50)


class ReleaseApprovalIn(BaseModel):
    notes: str | None = Field(default=None, max_length=5000)


class ReleaseAssessmentOut(ORMModel):
    id: uuid.UUID
    product_id: uuid.UUID
    product_version: str
    policy_id: uuid.UUID | None
    status: ReleaseStatus
    checks: list[dict[str, Any]]
    summary: str
    metrics: dict[str, Any]
    accepted_risks: list[dict[str, Any]]
    approved_at: datetime | None
    approval_notes: str | None
    created_at: datetime
    product_name: str | None = None
