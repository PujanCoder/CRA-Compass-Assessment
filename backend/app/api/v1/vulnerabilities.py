"""Vulnerability intelligence endpoints."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import (
    OrgContext,
    PageParams,
    Permission,
    page_params,
    paginate,
    require_permission,
)
from app.api.v1.common import get_product, get_sbom, get_vulnerability
from app.core.errors import NotFoundError
from app.db.session import get_db
from app.models.enums import Severity
from app.models.product import SBOMComponent
from app.models.security import (
    ExploitabilityAssessment,
    ProductVulnerability,
    Vulnerability,
    VulnerabilitySourceRecord,
)
from app.schemas.api import (
    Page,
    ProductVulnerabilityOut,
    SyncRequest,
    SyncResultOut,
    VulnerabilityDetail,
    VulnerabilityOut,
)
from app.services.correlation import sync_sbom_vulnerabilities
from app.services.vuln_sources import source_health

router = APIRouter(tags=["vulnerabilities"])

SEVERITY_RANK = case(
    (Vulnerability.severity == Severity.CRITICAL, 5),
    (Vulnerability.severity == Severity.HIGH, 4),
    (Vulnerability.severity == Severity.MEDIUM, 3),
    (Vulnerability.severity == Severity.LOW, 2),
    (Vulnerability.severity == Severity.NONE, 1),
    else_=0,
)


def _direction(column, order: str):
    return column.desc() if order == "desc" else column.asc()


def _org_vulnerability_query(organisation_id: uuid.UUID, product_id: uuid.UUID | None = None):
    link = select(ProductVulnerability.vulnerability_id).where(
        ProductVulnerability.organisation_id == organisation_id
    )
    if product_id is not None:
        link = link.where(ProductVulnerability.product_id == product_id)
    return select(Vulnerability).where(Vulnerability.id.in_(link))


@router.get("/vulnerabilities", response_model=Page[VulnerabilityOut])
def list_vulnerabilities(
    context: Annotated[OrgContext, Depends(require_permission(Permission.VULN_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    q: Annotated[str | None, Query(max_length=200)] = None,
    severity: Severity | None = None,
    known_exploited: bool | None = None,
    product_id: uuid.UUID | None = None,
    sort: Annotated[str, Query(pattern="^(cvss|epss|published|identifier)$")] = "cvss",
    order: Annotated[str, Query(pattern="^(asc|desc)$")] = "desc",
) -> Page[VulnerabilityOut]:
    if product_id:
        get_product(db, context.organisation_id, product_id)
    query = _org_vulnerability_query(context.organisation_id, product_id)
    if q:
        pattern = f"%{q.strip().lower()}%"
        query = query.where(
            or_(
                func.lower(Vulnerability.canonical_id).like(pattern),
                func.lower(func.coalesce(Vulnerability.cve_id, "")).like(pattern),
                func.lower(func.coalesce(Vulnerability.summary, "")).like(pattern),
            )
        )
    if severity is not None:
        query = query.where(Vulnerability.severity == severity)
    if known_exploited is not None:
        query = query.where(Vulnerability.is_known_exploited == known_exploited)
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()

    if sort == "cvss":
        ordering = [_direction(func.coalesce(Vulnerability.cvss_score, 0), order)]
    elif sort == "epss":
        ordering = [_direction(func.coalesce(Vulnerability.epss_score, 0), order)]
    elif sort == "published":
        ordering = [_direction(Vulnerability.published_at, order)]
    else:
        ordering = [_direction(Vulnerability.canonical_id, order)]
    if sort != "identifier":
        ordering.append(SEVERITY_RANK.desc())
    rows = db.execute(
        query.order_by(*ordering).offset(params.offset).limit(params.page_size)
    ).scalars().all()
    return Page[VulnerabilityOut](
        **paginate([VulnerabilityOut.model_validate(row) for row in rows], total, params)
    )


@router.get("/vulnerabilities/sources/status")
def sources_status(
    context: Annotated[OrgContext, Depends(require_permission(Permission.VULN_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> list[dict]:
    return [
        {
            "source": status.source,
            "available": status.available,
            "stale": status.stale,
            "fetched_at": status.fetched_at.isoformat() if status.fetched_at else None,
            "message": status.message,
            "cached_entries": status.cached_entries,
        }
        for status in source_health(db)
    ]


@router.get("/vulnerabilities/{vulnerability_id}", response_model=VulnerabilityDetail)
def get_vulnerability_detail(
    vulnerability_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.VULN_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> VulnerabilityDetail:
    linked = db.execute(
        select(ProductVulnerability.id)
        .where(
            ProductVulnerability.organisation_id == context.organisation_id,
            ProductVulnerability.vulnerability_id == vulnerability_id,
        )
        .limit(1)
    ).first()
    if linked is None:
        raise NotFoundError("Vulnerability not found")
    vulnerability = get_vulnerability(db, vulnerability_id)
    detail = VulnerabilityDetail.model_validate(vulnerability)

    records = db.execute(
        select(VulnerabilitySourceRecord).where(
            VulnerabilitySourceRecord.vulnerability_id == vulnerability.id
        )
    ).scalars().all()
    detail.source_records = [
        {
            "source": record.source,
            "source_id": record.source_id,
            "fetched_at": record.fetched_at.isoformat() if record.fetched_at else None,
            "payload_hash": record.payload_hash,
        }
        for record in records
    ]
    matches = db.execute(
        select(ProductVulnerability).where(
            ProductVulnerability.organisation_id == context.organisation_id,
            ProductVulnerability.vulnerability_id == vulnerability.id,
        )
    ).scalars().all()
    component_ids = [match.component_id for match in matches]
    components = {
        component.id: component
        for component in db.execute(
            select(SBOMComponent).where(SBOMComponent.id.in_(component_ids))
        ).scalars()
    } if component_ids else {}
    detail.product_matches = [
        {
            "id": str(match.id),
            "product_id": str(match.product_id),
            "component_id": str(match.component_id),
            "component_name": components[match.component_id].name if match.component_id in components else None,
            "component_version": components[match.component_id].version if match.component_id in components else None,
            "installed_version": match.installed_version,
            "fixed_version": match.fixed_version,
            "matched_range": match.matched_range,
            "status": match.status,
        }
        for match in matches
    ]
    assessments = db.execute(
        select(ExploitabilityAssessment).where(
            ExploitabilityAssessment.organisation_id == context.organisation_id,
            ExploitabilityAssessment.vulnerability_id == vulnerability.id,
        )
    ).scalars().all()
    detail.assessments = [
        {
            "id": str(assessment.id),
            "product_id": str(assessment.product_id),
            "status": assessment.status.value,
            "confidence": assessment.confidence.value,
            "reachability": assessment.reachability.value,
            "review_status": assessment.review_status.value,
            "reasoning": assessment.reasoning,
        }
        for assessment in assessments
    ]
    return detail


@router.post("/vulnerabilities/sync", response_model=SyncResultOut)
def sync_vulnerabilities(
    payload: SyncRequest,
    context: Annotated[OrgContext, Depends(require_permission(Permission.VULN_SYNC))],
    db: Annotated[Session, Depends(get_db)],
) -> SyncResultOut:
    if payload.sbom_id is None:
        raise NotFoundError("sbom_id is required")
    sbom = get_sbom(db, context.organisation_id, payload.sbom_id)
    product = get_product(db, context.organisation_id, sbom.product_id)
    report = sync_sbom_vulnerabilities(
        db,
        organisation_id=context.organisation_id,
        product=product,
        sbom=sbom,
        actor_id=context.user.id,
        query_nvd=payload.include_nvd,
    )
    db.commit()
    return SyncResultOut(sbom_id=sbom.id, report=report.as_dict())


@router.get("/products/{product_id}/vulnerabilities", response_model=Page[ProductVulnerabilityOut])
def product_vulnerabilities(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.VULN_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    severity: Severity | None = None,
    known_exploited: bool | None = None,
    status_filter: Annotated[str | None, Query(alias="status", max_length=40)] = None,
) -> Page[ProductVulnerabilityOut]:
    product = get_product(db, context.organisation_id, product_id)
    query = (
        select(ProductVulnerability, Vulnerability, SBOMComponent)
        .join(Vulnerability, Vulnerability.id == ProductVulnerability.vulnerability_id)
        .join(SBOMComponent, SBOMComponent.id == ProductVulnerability.component_id)
        .where(
            ProductVulnerability.organisation_id == context.organisation_id,
            ProductVulnerability.product_id == product.id,
        )
    )
    if severity is not None:
        query = query.where(Vulnerability.severity == severity)
    if known_exploited is not None:
        query = query.where(Vulnerability.is_known_exploited == known_exploited)
    if status_filter:
        query = query.where(ProductVulnerability.status == status_filter)
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = db.execute(
        query.order_by(
            func.coalesce(Vulnerability.cvss_score, 0).desc(), Vulnerability.canonical_id
        )
        .offset(params.offset)
        .limit(params.page_size)
    ).all()
    items = [
        ProductVulnerabilityOut(
            id=match.id,
            product_id=match.product_id,
            component_id=match.component_id,
            vulnerability_id=match.vulnerability_id,
            component_name=component.name,
            component_version=component.version,
            vulnerability=VulnerabilityOut.model_validate(vulnerability),
            matched_range=match.matched_range,
            installed_version=match.installed_version,
            fixed_version=match.fixed_version,
            status=match.status,
            first_seen_at=match.first_seen_at,
            last_seen_at=match.last_seen_at,
        )
        for match, vulnerability, component in rows
    ]
    return Page[ProductVulnerabilityOut](**paginate(items, total, params))
