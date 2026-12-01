"""Import every model so SQLAlchemy's registry is complete."""

from app.models.compliance import (
    AuditLog,
    BackgroundJob,
    ComplianceMapping,
    ComplianceRequirement,
    IncidentProduct,
    IncidentTimeline,
    IntegrationConfiguration,
    Notification,
    RegulatoryReport,
    SecurityIncident,
    SourceSyncState,
)
from app.models.core import (
    Organisation,
    OrganisationMembership,
    PasswordResetToken,
    User,
    UserSession,
)
from app.models.product import ComponentDependency, Product, ProductVersion, SBOM, SBOMComponent
from app.models.security import (
    Evidence,
    ExploitabilityAssessment,
    ProductVulnerability,
    VEXStatement,
    Vulnerability,
    VulnerabilityCache,
    VulnerabilitySourceRecord,
)

__all__ = [
    "AuditLog", "BackgroundJob", "ComplianceMapping", "ComplianceRequirement",
    "ComponentDependency", "Evidence", "ExploitabilityAssessment", "IncidentProduct",
    "IncidentTimeline", "IntegrationConfiguration", "Notification", "Organisation",
    "OrganisationMembership", "PasswordResetToken", "Product", "ProductVersion",
    "ProductVulnerability", "RegulatoryReport", "SBOM", "SBOMComponent", "SecurityIncident",
    "SourceSyncState", "User", "UserSession", "VEXStatement", "Vulnerability",
    "VulnerabilityCache", "VulnerabilitySourceRecord",
]
