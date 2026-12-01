"""CRA compliance mapping endpoints."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, Permission, require_permission
from app.api.v1.common import get_product
from app.core.errors import NotFoundError
from app.db.session import get_db
from app.models.compliance import ComplianceMapping, ComplianceRequirement
from app.models.enums import ComplianceCategory, ComplianceStatus
from app.schemas.api import (
    ComplianceMappingOut,
    ComplianceMappingUpdate,
    MessageResponse,
    ProductComplianceOut,
    RequirementOut,
)
from app.services.audit import record_audit
from app.services.cra_requirements import REQUIREMENTS, seed_requirements

router = APIRouter(tags=["compliance"])

DISCLAIMER = (
    "CRA Compass maps product evidence to requirements of Regulation (EU) 2024/2847. "
    "It does not certify compliance, does not provide legal advice and does not guarantee "
    "that a product meets the Regulation. Requirement references must be verified against the "
    "official text on EUR-Lex before being relied upon."
)


def _ensure_mappings(db: Session, organisation_id: uuid.UUID, product_id: uuid.UUID) -> list[ComplianceMapping]:
    requirements = db.execute(
        select(ComplianceRequirement).order_by(ComplianceRequirement.sort_order)
    ).scalars().all()
    if not requirements:
        seed_requirements(db)
        requirements = db.execute(
            select(ComplianceRequirement).order_by(ComplianceRequirement.sort_order)
        ).scalars().all()
    existing = {
        mapping.requirement_id: mapping
        for mapping in db.execute(
            select(ComplianceMapping).where(
                ComplianceMapping.organisation_id == organisation_id,
                ComplianceMapping.product_id == product_id,
            )
        ).scalars()
    }
    for requirement in requirements:
        if requirement.id not in existing:
            mapping = ComplianceMapping(
                organisation_id=organisation_id,
                product_id=product_id,
                requirement_id=requirement.id,
                status=ComplianceStatus.NOT_ASSESSED,
            )
            db.add(mapping)
            existing[requirement.id] = mapping
    db.flush()
    return list(existing.values())


@router.get("/compliance/requirements", response_model=list[RequirementOut])
def list_requirements(
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_READ))],
    db: Annotated[Session, Depends(get_db)],
    category: ComplianceCategory | None = None,
) -> list[RequirementOut]:
    query = select(ComplianceRequirement).order_by(ComplianceRequirement.sort_order)
    if category is not None:
        query = query.where(ComplianceRequirement.category == category)
    rows = db.execute(query).scalars().all()
    if not rows:
        seed_requirements(db)
        db.commit()
        rows = db.execute(query).scalars().all()
    return [RequirementOut.model_validate(row) for row in rows]


@router.post("/compliance/seed", response_model=MessageResponse)
def refresh_requirements(
    context: Annotated[OrgContext, Depends(require_permission(Permission.ORG_ADMIN))],
    db: Annotated[Session, Depends(get_db)],
) -> MessageResponse:
    count = seed_requirements(db)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="compliance.catalogue_refreshed",
        entity_type="compliance_requirement",
        changes={"count": count},
    )
    db.commit()
    return MessageResponse(message=f"Requirement catalogue refreshed ({count} entries)")


@router.get("/products/{product_id}/compliance", response_model=ProductComplianceOut)
def product_compliance(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_READ))],
    db: Annotated[Session, Depends(get_db)],
    category: Annotated[ComplianceCategory | None, Query()] = None,
) -> ProductComplianceOut:
    product = get_product(db, context.organisation_id, product_id)
    _ensure_mappings(db, context.organisation_id, product.id)
    db.commit()

    query = (
        select(ComplianceMapping, ComplianceRequirement)
        .join(ComplianceRequirement, ComplianceRequirement.id == ComplianceMapping.requirement_id)
        .where(
            ComplianceMapping.organisation_id == context.organisation_id,
            ComplianceMapping.product_id == product.id,
        )
    )
    if category is not None:
        query = query.where(ComplianceRequirement.category == category)
    rows = db.execute(query.order_by(ComplianceRequirement.sort_order)).all()

    summary: dict[str, int] = {}
    mappings: list[ComplianceMappingOut] = []
    for mapping, requirement in rows:
        summary[mapping.status.value] = summary.get(mapping.status.value, 0) + 1
        item = ComplianceMappingOut.model_validate(mapping)
        item.requirement = RequirementOut.model_validate(requirement)
        mappings.append(item)
    summary["total"] = len(rows)
    return ProductComplianceOut(
        product_id=product.id, summary=summary, mappings=mappings, disclaimer=DISCLAIMER
    )


@router.patch(
    "/products/{product_id}/compliance/{requirement_id}", response_model=ComplianceMappingOut
)
def update_mapping(
    product_id: uuid.UUID,
    requirement_id: uuid.UUID,
    payload: ComplianceMappingUpdate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> ComplianceMappingOut:
    product = get_product(db, context.organisation_id, product_id)
    requirement = db.get(ComplianceRequirement, requirement_id)
    if requirement is None:
        raise NotFoundError("Requirement not found")
    _ensure_mappings(db, context.organisation_id, product.id)
    mapping = db.execute(
        select(ComplianceMapping).where(
            ComplianceMapping.organisation_id == context.organisation_id,
            ComplianceMapping.product_id == product.id,
            ComplianceMapping.requirement_id == requirement.id,
        )
    ).scalar_one_or_none()
    if mapping is None:
        raise NotFoundError("Compliance mapping not found")
    mapping.status = payload.status
    mapping.notes = payload.notes
    mapping.evidence_ids = payload.evidence_ids
    mapping.assessed_by_id = context.user.id
    mapping.assessed_at = datetime.now(UTC)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="compliance.mapping_updated",
        entity_type="compliance_mapping",
        entity_id=mapping.id,
        changes={
            "requirement": requirement.requirement_id,
            "status": payload.status.value,
            "evidence_ids": len(payload.evidence_ids),
        },
    )
    db.commit()
    item = ComplianceMappingOut.model_validate(mapping)
    item.requirement = RequirementOut.model_validate(requirement)
    return item


@router.get("/compliance/summary")
def organisation_compliance_summary(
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
    compliant = counts.get(ComplianceStatus.COMPLIANT.value, 0)
    return {
        "total_mappings": total,
        "counts": counts,
        "coverage_percent": round((compliant / total) * 100, 1) if total else 0.0,
        "requirements_in_catalogue": db.execute(
            select(func.count()).select_from(ComplianceRequirement)
        ).scalar_one(),
        "catalogue_entries": len(REQUIREMENTS),
        "disclaimer": DISCLAIMER,
    }
