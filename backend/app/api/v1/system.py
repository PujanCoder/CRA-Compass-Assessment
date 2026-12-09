"""Dashboard, notifications, audit, integrations and job endpoints.

Every dashboard figure is produced by a database query; there are no hardcoded
demo numbers in these responses.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import (
    OrgContext,
    PageParams,
    Permission,
    page_params,
    paginate,
    require_permission,
)
from app.api.v1.common import get_product
from app.core.config import settings
from app.core.errors import NotFoundError, ValidationAppError
from app.db.session import get_db
from app.models.compliance import (
    AuditLog,
    BackgroundJob,
    ComplianceMapping,
    ComplianceRequirement,
    IncidentProduct,
    IntegrationConfiguration,
    Notification,
    RegulatoryReport,
    SecurityIncident,
    SourceSyncState,
)
from app.models.enums import (
    AssessmentStatus,
    ComplianceStatus,
    EvidenceVerification,
    IncidentStatus,
    JobStatus,
    ReportStatus,
    ReviewStatus,
    Severity,
)
from app.models.product import Product, SBOM, SBOMComponent
from app.models.security import (
    Evidence,
    ExploitabilityAssessment,
    ProductVulnerability,
    VEXStatement,
    Vulnerability,
)
from app.schemas.api import (
    AuditLogOut,
    IntegrationOut,
    IntegrationUpdate,
    JobOut,
    MessageResponse,
    NotificationOut,
    Page,
)
from app.services.audit import record_audit
from app.services.incidents import compute_deadlines
from app.services.sbom_generator import tool_status

router = APIRouter(tags=["platform"])


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------
@router.get("/notifications", response_model=Page[NotificationOut])
def list_notifications(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    unread_only: bool = False,
) -> Page[NotificationOut]:
    query = select(Notification).where(
        Notification.organisation_id == context.organisation_id,
        (Notification.user_id == context.user.id) | (Notification.user_id.is_(None)),
    )
    if unread_only:
        query = query.where(Notification.read_at.is_(None))
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = db.execute(
        query.order_by(Notification.created_at.desc())
        .offset(params.offset)
        .limit(params.page_size)
    ).scalars().all()
    return Page[NotificationOut](
        **paginate([NotificationOut.model_validate(row) for row in rows], total, params)
    )


@router.get("/notifications/unread-count")
def unread_count(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, int]:
    count = db.execute(
        select(func.count())
        .select_from(Notification)
        .where(
            Notification.organisation_id == context.organisation_id,
            (Notification.user_id == context.user.id) | (Notification.user_id.is_(None)),
            Notification.read_at.is_(None),
        )
    ).scalar_one()
    return {"unread": count}


@router.post("/notifications/{notification_id}/read", response_model=NotificationOut)
def mark_read(
    notification_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> NotificationOut:
    notification = db.execute(
        select(Notification).where(
            Notification.id == notification_id,
            Notification.organisation_id == context.organisation_id,
        )
    ).scalar_one_or_none()
    if notification is None:
        raise NotFoundError("Notification not found")
    notification.read_at = datetime.now(UTC)
    db.commit()
    return NotificationOut.model_validate(notification)


@router.post("/notifications/read-all", response_model=MessageResponse)
def mark_all_read(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> MessageResponse:
    now = datetime.now(UTC)
    for notification in db.execute(
        select(Notification).where(
            Notification.organisation_id == context.organisation_id,
            (Notification.user_id == context.user.id) | (Notification.user_id.is_(None)),
            Notification.read_at.is_(None),
        )
    ).scalars():
        notification.read_at = now
    db.commit()
    return MessageResponse(message="All notifications marked as read")


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------
@router.get("/audit-logs", response_model=Page[AuditLogOut])
def list_audit_logs(
    context: Annotated[OrgContext, Depends(require_permission(Permission.AUDIT_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    action: Annotated[str | None, Query(max_length=120)] = None,
    entity_type: Annotated[str | None, Query(max_length=80)] = None,
) -> Page[AuditLogOut]:
    query = select(AuditLog).where(AuditLog.organisation_id == context.organisation_id)
    if action:
        query = query.where(AuditLog.action == action)
    if entity_type:
        query = query.where(AuditLog.entity_type == entity_type)
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = db.execute(
        query.order_by(AuditLog.created_at.desc()).offset(params.offset).limit(params.page_size)
    ).scalars().all()
    return Page[AuditLogOut](
        **paginate([AuditLogOut.model_validate(row) for row in rows], total, params)
    )


# ---------------------------------------------------------------------------
# Integrations
# ---------------------------------------------------------------------------
INTEGRATION_CATALOG = [
    {
        "kind": "osv",
        "name": "OSV",
        "category": "vulnerability_source",
        "requires_credentials": False,
        "description": "Open Source Vulnerabilities database (public API).",
    },
    {
        "kind": "nvd",
        "name": "NVD",
        "category": "vulnerability_source",
        "requires_credentials": False,
        "description": "NIST National Vulnerability Database. An API key is optional and only raises rate limits.",
    },
    {
        "kind": "kev",
        "name": "CISA KEV",
        "category": "vulnerability_source",
        "requires_credentials": False,
        "description": "CISA Known Exploited Vulnerabilities catalogue (public JSON feed).",
    },
    {
        "kind": "epss",
        "name": "FIRST EPSS",
        "category": "vulnerability_source",
        "requires_credentials": False,
        "description": "Exploit Prediction Scoring System (public API).",
    },
    {
        "kind": "syft",
        "name": "Syft",
        "category": "sbom_tool",
        "requires_credentials": False,
        "description": "SBOM generation for directories and container images.",
    },
    {
        "kind": "cdxgen",
        "name": "cdxgen",
        "category": "sbom_tool",
        "requires_credentials": False,
        "description": "CycloneDX generation for development ecosystems.",
    },
    {
        "kind": "smtp",
        "name": "Email notifications",
        "category": "optional",
        "requires_credentials": True,
        "description": "Optional SMTP delivery. The platform works fully without it.",
    },
    {
        "kind": "ollama",
        "name": "Local AI (Ollama)",
        "category": "optional",
        "requires_credentials": False,
        "description": "Optional local model for narrative drafting. Never required for core features.",
    },
]


@router.get("/integrations")
def list_integrations(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    configured = {
        item.kind: item
        for item in db.execute(
            select(IntegrationConfiguration).where(
                IntegrationConfiguration.organisation_id == context.organisation_id
            )
        ).scalars()
    }
    tools = {tool.name: tool for tool in tool_status()}
    catalog = []
    for entry in INTEGRATION_CATALOG:
        kind = str(entry["kind"])
        record = configured.get(kind)
        runtime_status = None
        if kind in tools:
            runtime_status = "available" if tools[kind].available else "not_installed"
        catalog.append(
            {
                **entry,
                "enabled": record.enabled if record else kind in {"osv", "nvd", "kev", "epss"},
                "configured": record is not None,
                "last_status": record.last_status if record else runtime_status,
                "last_error": record.last_error if record else None,
                "config": record.config if record else {},
                "runtime_status": runtime_status,
                "install_hint": tools[kind].install_hint if kind in tools else None,
            }
        )
    return {
        "integrations": catalog,
        "runtime": {
            "offline_mode": settings.offline_mode,
            "email_enabled": settings.email_enabled,
            "ollama_enabled": settings.ollama_enabled,
            "redis_configured": bool(settings.redis_url),
        },
    }


@router.patch("/integrations/{kind}", response_model=IntegrationOut)
def update_integration(
    kind: str,
    payload: IntegrationUpdate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.INTEGRATION_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> IntegrationOut:
    if kind not in {entry["kind"] for entry in INTEGRATION_CATALOG}:
        raise NotFoundError("Unknown integration")
    record = db.execute(
        select(IntegrationConfiguration).where(
            IntegrationConfiguration.organisation_id == context.organisation_id,
            IntegrationConfiguration.kind == kind,
        )
    ).scalar_one_or_none()
    if record is None:
        record = IntegrationConfiguration(
            organisation_id=context.organisation_id, kind=kind, enabled=True, config={}
        )
        db.add(record)
    if payload.enabled is not None:
        record.enabled = payload.enabled
    if payload.config is not None:
        blocked = {"password", "secret", "token", "api_key"}
        if any(key.lower() in blocked for key in payload.config):
            raise ValidationAppError(
                "Secrets must be supplied through environment variables, not stored in integration config"
            )
        record.config = payload.config
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="integration.updated",
        entity_type="integration",
        entity_id=kind,
        changes={"enabled": record.enabled},
    )
    db.commit()
    return IntegrationOut.model_validate(record)


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------
@router.get("/jobs", response_model=Page[JobOut])
def list_jobs(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    status_filter: Annotated[JobStatus | None, Query(alias="status")] = None,
) -> Page[JobOut]:
    query = select(BackgroundJob).where(
        BackgroundJob.organisation_id == context.organisation_id
    )
    if status_filter is not None:
        query = query.where(BackgroundJob.status == status_filter)
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = db.execute(
        query.order_by(BackgroundJob.created_at.desc())
        .offset(params.offset)
        .limit(params.page_size)
    ).scalars().all()
    return Page[JobOut](**paginate([JobOut.model_validate(row) for row in rows], total, params))


# ---------------------------------------------------------------------------
# Dashboards
# ---------------------------------------------------------------------------
def _severity_distribution(db: Session, organisation_id: uuid.UUID) -> dict[str, int]:
    rows = db.execute(
        select(
            Vulnerability.severity,
            func.count(func.distinct(ProductVulnerability.vulnerability_id)),
        )
        .join(ProductVulnerability, ProductVulnerability.vulnerability_id == Vulnerability.id)
        .where(ProductVulnerability.organisation_id == organisation_id)
        .group_by(Vulnerability.severity)
    ).all()
    distribution = {severity.value: 0 for severity in Severity}
    for severity, count in rows:
        distribution[severity.value] = count
    return distribution


def _trend(db: Session, organisation_id: uuid.UUID, weeks: int = 12) -> list[dict]:
    since = datetime.now(UTC) - timedelta(weeks=weeks)
    # One finding is counted once, on the day it was first seen for any product.
    first_seen = (
        select(
            ProductVulnerability.vulnerability_id.label("vulnerability_id"),
            func.min(ProductVulnerability.first_seen_at).label("first_seen_at"),
        )
        .where(ProductVulnerability.organisation_id == organisation_id)
        .group_by(ProductVulnerability.vulnerability_id)
        .subquery()
    )
    rows = db.execute(
        select(first_seen.c.first_seen_at, Vulnerability.severity)
        .join(Vulnerability, Vulnerability.id == first_seen.c.vulnerability_id)
        .where(first_seen.c.first_seen_at >= since)
    ).all()
    buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"critical": 0, "high": 0, "other": 0})
    for seen_at, severity in rows:
        if seen_at is None:
            continue
        key = seen_at.strftime("%Y-W%W")
        if severity is Severity.CRITICAL:
            buckets[key]["critical"] += 1
        elif severity is Severity.HIGH:
            buckets[key]["high"] += 1
        else:
            buckets[key]["other"] += 1
    return [
        {"week": week, **counts}
        for week, counts in sorted(buckets.items())
    ]


def _evidence_completeness(db: Session, organisation_id: uuid.UUID) -> dict:
    total = db.execute(
        select(func.count()).select_from(Evidence).where(Evidence.organisation_id == organisation_id)
    ).scalar_one()
    verified = db.execute(
        select(func.count())
        .select_from(Evidence)
        .where(
            Evidence.organisation_id == organisation_id,
            Evidence.verification_status == EvidenceVerification.VERIFIED,
        )
    ).scalar_one()
    tampered = db.execute(
        select(func.count())
        .select_from(Evidence)
        .where(
            Evidence.organisation_id == organisation_id,
            Evidence.verification_status == EvidenceVerification.TAMPERED,
        )
    ).scalar_one()
    by_type = db.execute(
        select(Evidence.evidence_type, func.count())
        .where(Evidence.organisation_id == organisation_id)
        .group_by(Evidence.evidence_type)
    ).all()
    return {
        "total": total,
        "verified": verified,
        "tampered": tampered,
        "verification_rate": round((verified / total) * 100, 1) if total else 0.0,
        "by_type": {evidence_type.value: count for evidence_type, count in by_type},
    }


def _upcoming_deadlines(db: Session, organisation_id: uuid.UUID, limit: int = 10) -> list[dict]:
    incidents = db.execute(
        select(SecurityIncident).where(
            SecurityIncident.organisation_id == organisation_id,
            SecurityIncident.reportable.is_(True),
            SecurityIncident.status != IncidentStatus.CLOSED,
        )
    ).scalars().all()
    deadlines: list[dict] = []
    for incident in incidents:
        for deadline in compute_deadlines(incident):
            if deadline.due_at is None or deadline.state == "closed":
                continue
            deadlines.append(
                {
                    "incident_id": str(incident.id),
                    "reference": incident.reference,
                    "title": incident.title,
                    **deadline.as_dict(),
                }
            )
    deadlines.sort(key=lambda item: item["due_at"])
    return deadlines[:limit]


@router.get("/dashboard/overview")
def dashboard_overview(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    org_id = context.organisation_id
    products = db.execute(
        select(func.count()).select_from(Product).where(Product.organisation_id == org_id)
    ).scalar_one()
    active_products = db.execute(
        select(func.count())
        .select_from(Product)
        .where(Product.organisation_id == org_id, Product.status == "active")
    ).scalar_one()
    sboms = db.execute(
        select(func.count()).select_from(SBOM).where(SBOM.organisation_id == org_id)
    ).scalar_one()
    components = db.execute(
        select(func.count())
        .select_from(SBOMComponent)
        .where(SBOMComponent.organisation_id == org_id)
    ).scalar_one()
    vulnerabilities = db.execute(
        select(func.count(func.distinct(ProductVulnerability.vulnerability_id))).where(
            ProductVulnerability.organisation_id == org_id
        )
    ).scalar_one()
    kev = db.execute(
        select(func.count(func.distinct(ProductVulnerability.vulnerability_id)))
        .join(Vulnerability, Vulnerability.id == ProductVulnerability.vulnerability_id)
        .where(
            ProductVulnerability.organisation_id == org_id,
            Vulnerability.is_known_exploited.is_(True),
        )
    ).scalar_one()
    unresolved = db.execute(
        select(func.count())
        .select_from(ExploitabilityAssessment)
        .where(
            ExploitabilityAssessment.organisation_id == org_id,
            ExploitabilityAssessment.status.in_(
                [AssessmentStatus.POTENTIALLY_AFFECTED, AssessmentStatus.UNDER_INVESTIGATION,
                 AssessmentStatus.INSUFFICIENT_EVIDENCE, AssessmentStatus.CONFIRMED_AFFECTED]
            ),
        )
    ).scalar_one()
    pending_reviews = db.execute(
        select(func.count())
        .select_from(ExploitabilityAssessment)
        .where(
            ExploitabilityAssessment.organisation_id == org_id,
            ExploitabilityAssessment.review_status == ReviewStatus.PENDING,
        )
    ).scalar_one()
    remediated = db.execute(
        select(func.count())
        .select_from(ProductVulnerability)
        .where(ProductVulnerability.organisation_id == org_id, ProductVulnerability.status == "resolved")
    ).scalar_one()
    total_matches = db.execute(
        select(func.count())
        .select_from(ProductVulnerability)
        .where(ProductVulnerability.organisation_id == org_id)
    ).scalar_one()
    open_incidents = db.execute(
        select(func.count())
        .select_from(SecurityIncident)
        .where(
            SecurityIncident.organisation_id == org_id,
            SecurityIncident.status != IncidentStatus.CLOSED,
        )
    ).scalar_one()
    vex_counts = db.execute(
        select(VEXStatement.status, func.count())
        .where(VEXStatement.organisation_id == org_id)
        .group_by(VEXStatement.status)
    ).all()
    compliance_rows = db.execute(
        select(ComplianceMapping.status, func.count())
        .where(ComplianceMapping.organisation_id == org_id)
        .group_by(ComplianceMapping.status)
    ).all()
    reports_due = db.execute(
        select(func.count())
        .select_from(RegulatoryReport)
        .where(
            RegulatoryReport.organisation_id == org_id,
            RegulatoryReport.status.in_([ReportStatus.DRAFT, ReportStatus.IN_REVIEW]),
        )
    ).scalar_one()

    return {
        "totals": {
            "products": products,
            "active_products": active_products,
            "sboms": sboms,
            "components": components,
            "vulnerabilities": vulnerabilities,
            "known_exploited": kev,
            "unresolved_assessments": unresolved,
            "pending_reviews": pending_reviews,
            "open_incidents": open_incidents,
            "reports_in_progress": reports_due,
            "evidence_records": db.execute(
                select(func.count()).select_from(Evidence).where(Evidence.organisation_id == org_id)
            ).scalar_one(),
        },
        "severity_distribution": _severity_distribution(db, org_id),
        "remediation": {
            "total_matches": total_matches,
            "resolved": remediated,
            "progress_percent": round((remediated / total_matches) * 100, 1) if total_matches else 0.0,
        },
        "vex": {status.value: count for status, count in vex_counts},
        "compliance": {status.value: count for status, count in compliance_rows},
        "trend": _trend(db, org_id),
        "upcoming_deadlines": _upcoming_deadlines(db, org_id),
        "evidence": _evidence_completeness(db, org_id),
        "top_products": [
            {
                "id": str(product.id),
                "name": product.name,
                "version": product.version,
                "vulnerabilities": db.execute(
                    select(func.count())
                    .select_from(ProductVulnerability)
                    .where(
                        ProductVulnerability.organisation_id == org_id,
                        ProductVulnerability.product_id == product.id,
                    )
                ).scalar_one(),
                "critical": db.execute(
                    select(func.count())
                    .select_from(ProductVulnerability)
                    .join(Vulnerability, Vulnerability.id == ProductVulnerability.vulnerability_id)
                    .where(
                        ProductVulnerability.organisation_id == org_id,
                        ProductVulnerability.product_id == product.id,
                        Vulnerability.severity == Severity.CRITICAL,
                    )
                ).scalar_one(),
            }
            for product in db.execute(
                select(Product).where(Product.organisation_id == org_id).limit(50)
            ).scalars()
        ],
        "data_freshness": [
            {
                "source": state.source,
                "last_success_at": state.last_success_at.isoformat() if state.last_success_at else None,
                "status": state.last_status,
            }
            for state in db.execute(select(SourceSyncState)).scalars()
        ],
        "ai_enabled": settings.ollama_enabled,
        "generated_at": datetime.now(UTC).isoformat(),
    }


@router.get("/dashboard/products/{product_id}")
def dashboard_product(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    product = get_product(db, context.organisation_id, product_id)
    org_id = context.organisation_id
    severity_rows = db.execute(
        select(
            Vulnerability.severity,
            func.count(func.distinct(ProductVulnerability.vulnerability_id)),
        )
        .join(ProductVulnerability, ProductVulnerability.vulnerability_id == Vulnerability.id)
        .where(
            ProductVulnerability.organisation_id == org_id,
            ProductVulnerability.product_id == product.id,
        )
        .group_by(Vulnerability.severity)
    ).all()
    severity = {item.value: 0 for item in Severity}
    for key, count in severity_rows:
        severity[key.value] = count
    assessments = db.execute(
        select(ExploitabilityAssessment.status, func.count())
        .where(
            ExploitabilityAssessment.organisation_id == org_id,
            ExploitabilityAssessment.product_id == product.id,
        )
        .group_by(ExploitabilityAssessment.status)
    ).all()
    sboms = db.execute(
        select(SBOM).where(SBOM.organisation_id == org_id, SBOM.product_id == product.id)
        .order_by(SBOM.created_at.desc())
    ).scalars().all()
    return {
        "product": {
            "id": str(product.id),
            "name": product.name,
            "version": product.version,
            "status": product.status.value,
        },
        "severity_distribution": severity,
        "assessments": {status.value: count for status, count in assessments},
        "sboms": [
            {
                "id": str(sbom.id),
                "format": sbom.format.value,
                "components": sbom.component_count,
                "created_at": sbom.created_at.isoformat(),
            }
            for sbom in sboms
        ],
        "components": db.execute(
            select(func.count())
            .select_from(SBOMComponent)
            .join(SBOM, SBOM.id == SBOMComponent.sbom_id)
            .where(SBOM.organisation_id == org_id, SBOM.product_id == product.id)
        ).scalar_one(),
        "open_incidents": db.execute(
            select(func.count())
            .select_from(IncidentProduct)
            .join(SecurityIncident, SecurityIncident.id == IncidentProduct.incident_id)
            .where(
                IncidentProduct.product_id == product.id,
                SecurityIncident.status != IncidentStatus.CLOSED,
            )
        ).scalar_one(),
    }


@router.get("/dashboard/vulnerabilities")
def dashboard_vulnerabilities(
    context: Annotated[OrgContext, Depends(require_permission(Permission.VULN_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    org_id = context.organisation_id
    top = db.execute(
        select(Vulnerability, func.count(ProductVulnerability.id).label("matches"))
        .join(ProductVulnerability, ProductVulnerability.vulnerability_id == Vulnerability.id)
        .where(ProductVulnerability.organisation_id == org_id)
        .group_by(Vulnerability.id)
        .order_by(func.coalesce(Vulnerability.cvss_score, 0).desc())
        .limit(10)
    ).all()
    return {
        "severity_distribution": _severity_distribution(db, org_id),
        "trend": _trend(db, org_id),
        "top_vulnerabilities": [
            {
                "id": str(vulnerability.id),
                "identifier": vulnerability.cve_id or vulnerability.canonical_id,
                "severity": vulnerability.severity.value,
                "cvss_score": vulnerability.cvss_score,
                "epss_score": vulnerability.epss_score,
                "known_exploited": vulnerability.is_known_exploited,
                "matches": matches,
            }
            for vulnerability, matches in top
        ],
        "by_source": {
            source: count
            for source, count in db.execute(
                select(Vulnerability.primary_source, func.count())
                .join(ProductVulnerability, ProductVulnerability.vulnerability_id == Vulnerability.id)
                .where(ProductVulnerability.organisation_id == org_id)
                .group_by(Vulnerability.primary_source)
            ).all()
        },
    }


@router.get("/dashboard/incidents")
def dashboard_incidents(
    context: Annotated[OrgContext, Depends(require_permission(Permission.INCIDENT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    org_id = context.organisation_id
    statuses = db.execute(
        select(SecurityIncident.status, func.count())
        .where(SecurityIncident.organisation_id == org_id)
        .group_by(SecurityIncident.status)
    ).all()
    return {
        "by_status": {status.value: count for status, count in statuses},
        "upcoming_deadlines": _upcoming_deadlines(db, org_id, limit=20),
        "reportable_open": db.execute(
            select(func.count())
            .select_from(SecurityIncident)
            .where(
                SecurityIncident.organisation_id == org_id,
                SecurityIncident.reportable.is_(True),
                SecurityIncident.status != IncidentStatus.CLOSED,
            )
        ).scalar_one(),
        "disclaimer": (
            "CRA Compass tracks deadlines and prepares drafts. The manufacturer is responsible for "
            "determining reportability and for submitting reports to the CSIRT and ENISA."
        ),
    }


@router.get("/dashboard/compliance")
def dashboard_compliance(
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    rows = db.execute(
        select(ComplianceMapping.status, func.count())
        .where(ComplianceMapping.organisation_id == context.organisation_id)
        .group_by(ComplianceMapping.status)
    ).all()
    counts = {status.value: count for status, count in rows}
    total = sum(counts.values())
    return {
        "counts": counts,
        "total": total,
        "requirements": db.execute(
            select(func.count()).select_from(ComplianceRequirement)
        ).scalar_one(),
        "coverage_percent": round(
            (counts.get(ComplianceStatus.COMPLIANT.value, 0) / total) * 100, 1
        ) if total else 0.0,
    }


@router.get("/dashboard/evidence")
def dashboard_evidence(
    context: Annotated[OrgContext, Depends(require_permission(Permission.EVIDENCE_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    return _evidence_completeness(db, context.organisation_id)
