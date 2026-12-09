"""Domain enumerations shared by models and schemas."""

from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    SUPER_ADMIN = "super_admin"
    ORG_ADMIN = "org_admin"
    SECURITY_ANALYST = "security_analyst"
    COMPLIANCE_OFFICER = "compliance_officer"
    VIEWER = "viewer"


ROLE_RANK: dict[str, int] = {
    Role.VIEWER: 10,
    Role.COMPLIANCE_OFFICER: 20,
    Role.SECURITY_ANALYST: 30,
    Role.ORG_ADMIN: 40,
    Role.SUPER_ADMIN: 100,
}


class MembershipStatus(StrEnum):
    ACTIVE = "active"
    INVITED = "invited"
    SUSPENDED = "suspended"


class ProductStatus(StrEnum):
    ACTIVE = "active"
    ARCHIVED = "archived"


class SBOMFormat(StrEnum):
    CYCLONEDX_JSON = "cyclonedx-json"
    CYCLONEDX_XML = "cyclonedx-xml"
    SPDX_JSON = "spdx-json"
    SPDX_TAG_VALUE = "spdx-tag-value"


class SBOMStatus(StrEnum):
    PARSED = "parsed"
    FAILED = "failed"
    PARTIAL = "partial"


class SBOMSource(StrEnum):
    UPLOAD = "upload"
    GENERATED = "generated"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"
    UNKNOWN = "unknown"


class AssessmentStatus(StrEnum):
    CONFIRMED_AFFECTED = "confirmed_affected"
    POTENTIALLY_AFFECTED = "potentially_affected"
    NOT_AFFECTED = "not_affected"
    UNDER_INVESTIGATION = "under_investigation"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class ReachabilityLevel(StrEnum):
    NONE = "none"                      # not present
    DEPENDENCY_PRESENCE = "dependency_presence"
    STATIC_CALL_PATH = "static_call_path"
    RUNTIME_EVIDENCE = "runtime_evidence"
    MANUAL_ASSESSMENT = "manual_assessment"
    UNKNOWN = "unknown"


class ReviewStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    CHANGES_REQUESTED = "changes_requested"


class VEXStatus(StrEnum):
    NOT_AFFECTED = "not_affected"
    AFFECTED = "affected"
    FIXED = "fixed"
    UNDER_INVESTIGATION = "under_investigation"


class VEXFormat(StrEnum):
    CYCLONEDX = "cyclonedx"
    CSAF = "csaf"


class EvidenceType(StrEnum):
    SBOM = "sbom"
    VULNERABILITY_DB = "vulnerability_database"
    SCANNER = "scanner"
    DEPENDENCY = "dependency"
    REACHABILITY = "reachability"
    VEX = "vex"
    REMEDIATION = "remediation"
    HUMAN_APPROVAL = "human_approval"
    INCIDENT = "incident"
    COMPLIANCE = "compliance"
    MANUAL = "manual"


class EvidenceVerification(StrEnum):
    UNVERIFIED = "unverified"
    VERIFIED = "verified"
    TAMPERED = "tampered"


class ComplianceCategory(StrEnum):
    LEGAL_REQUIREMENT = "legal_requirement"
    TECHNICAL_INTERPRETATION = "technical_interpretation"
    INTERNAL_RECOMMENDATION = "internal_recommendation"


class ComplianceStatus(StrEnum):
    NOT_ASSESSED = "not_assessed"
    IN_PROGRESS = "in_progress"
    COMPLIANT = "compliant"
    PARTIALLY_COMPLIANT = "partially_compliant"
    NON_COMPLIANT = "non_compliant"
    NOT_APPLICABLE = "not_applicable"


class IncidentStatus(StrEnum):
    DRAFT = "draft"
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    REPORTING = "reporting"
    CLOSED = "closed"


class IncidentType(StrEnum):
    ACTIVELY_EXPLOITED = "actively_exploited_vulnerability"
    SEVERE_INCIDENT = "severe_security_incident"
    VULNERABILITY = "vulnerability"


class ReportType(StrEnum):
    EARLY_WARNING = "early_warning"
    VULNERABILITY_NOTIFICATION = "vulnerability_notification"
    FINAL_REPORT = "final_report"


class ReportStatus(StrEnum):
    DRAFT = "draft"
    IN_REVIEW = "in_review"
    APPROVED = "approved"
    SUBMITTED = "submitted"
    SUPERSEDED = "superseded"


class NotificationType(StrEnum):
    KEV_MATCH = "kev_match"
    CRITICAL_FINDING = "critical_finding"
    INCIDENT_DEADLINE = "incident_deadline"
    SBOM_FAILURE = "sbom_failure"
    REVIEW_REMINDER = "review_reminder"
    SYSTEM = "system"


class JobStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class ProductCriticality(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskBand(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class RemediationStatus(StrEnum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    BLOCKED = "blocked"
    RESOLVED = "resolved"
    VERIFIED = "verified"
    ACCEPTED_RISK = "accepted_risk"
    WITHDRAWN = "withdrawn"


class RemediationAction(StrEnum):
    UPGRADE = "upgrade"
    PATCH = "patch"
    MITIGATE = "mitigate"
    REPLACE = "replace"
    ACCEPT = "accept"


class VerificationLevel(StrEnum):
    """How far a compliance assertion has been substantiated.

    Ordered from weakest to strongest; never promoted automatically.
    """

    NOT_ASSESSED = "not_assessed"
    SELF_DECLARED = "self_declared"
    EVIDENCE_SUBMITTED = "evidence_submitted"
    TECHNICALLY_VERIFIED = "technically_verified"
    INDEPENDENTLY_ASSESSED = "independently_assessed"


class AttackSurfaceKind(StrEnum):
    ENTRY_POINT = "entry_point"
    SERVICE = "service"
    DATA_STORE = "data_store"
    LIBRARY = "library"
    EXTERNAL_SERVICE = "external_service"


class SecurityEventType(StrEnum):
    VULNERABILITY_DISCOVERED = "vulnerability_discovered"
    KEV_MATCH = "kev_match"
    RISK_CHANGED = "risk_changed"
    REMEDIATION_CREATED = "remediation_created"
    REMEDIATION_VERIFIED = "remediation_verified"
    SYNC_COMPLETED = "sync_completed"
    INCIDENT_DEADLINE = "incident_deadline"
    COMPLIANCE_GAP = "compliance_gap"
    SYSTEM = "system"


class ReachabilityMethod(StrEnum):
    """How a reachability conclusion was produced."""

    DEPENDENCY_PRESENCE = "dependency_presence"
    PYTHON_IMPORT_ANALYSIS = "python_import_analysis"
    PYTHON_CALL_ANALYSIS = "python_call_analysis"
    SEMGREP = "semgrep"
    MANUAL = "manual"


class CraApplicability(StrEnum):
    """Preliminary screening result. Never a legal determination on its own."""

    IN_SCOPE = "in_scope"
    OUT_OF_SCOPE = "out_of_scope"
    NEEDS_REVIEW = "needs_review"


class CraClassification(StrEnum):
    """Annex classification of a product with digital elements."""

    DEFAULT = "default"
    IMPORTANT_CLASS_I = "important_class_i"
    IMPORTANT_CLASS_II = "important_class_ii"
    CRITICAL = "critical"
    NEEDS_REVIEW = "needs_review"


class ConformityRoute(StrEnum):
    """Conformity assessment procedures available under Article 32."""

    INTERNAL_CONTROL = "internal_control"
    EU_TYPE_EXAMINATION = "eu_type_examination"
    FULL_QUALITY_ASSURANCE = "full_quality_assurance"
    CERTIFICATION_SCHEME = "certification_scheme"
    NOT_APPLICABLE = "not_applicable"
    UNDETERMINED = "undetermined"


class ReleaseStatus(StrEnum):
    PENDING_ASSESSMENT = "pending_assessment"
    READY = "ready"
    READY_WITH_ACCEPTED_RISKS = "ready_with_accepted_risks"
    BLOCKED = "blocked"
    APPROVED = "approved"


class ReleaseCheckStatus(StrEnum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    NOT_APPLICABLE = "not_applicable"
