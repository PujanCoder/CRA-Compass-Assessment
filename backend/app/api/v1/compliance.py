"""CRA compliance mapping endpoints."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, Permission, require_permission
from app.api.v1.common import get_product
from app.core.errors import NotFoundError, ValidationAppError
from app.db.session import get_db
from app.models.compliance import ComplianceMapping, ComplianceRequirement
from app.models.enums import ComplianceCategory, ComplianceStatus, VerificationLevel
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
    level = payload.verification_level or mapping.verification_level
    if level in {VerificationLevel.TECHNICALLY_VERIFIED, VerificationLevel.INDEPENDENTLY_ASSESSED}:
        if not payload.evidence_ids and not mapping.evidence_ids:
            raise ValidationAppError(
                "Technically verified or independently assessed status requires at least one "
                "evidence record; upload evidence first and reference it here"
            )
        if level is VerificationLevel.INDEPENDENTLY_ASSESSED and not (payload.notes or mapping.notes):
            raise ValidationAppError(
                "Independently assessed status requires a reviewer note describing the assessment"
            )
    mapping.status = payload.status
    mapping.notes = payload.notes
    mapping.evidence_ids = payload.evidence_ids
    mapping.verification_level = level
    if payload.responsible_person is not None:
        mapping.responsible_person = payload.responsible_person
    mapping.assessed_by_id = context.user.id
    mapping.assessed_at = datetime.now(UTC)
    mapping.last_reviewed_at = datetime.now(UTC)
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
            "verification_level": level.value,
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


@router.get("/products/{product_id}/compliance/readiness")
def product_compliance_readiness(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    """Evidence completeness and gap analysis.  Never a certification."""
    product = get_product(db, context.organisation_id, product_id)
    _ensure_mappings(db, context.organisation_id, product.id)
    db.commit()

    rows = db.execute(
        select(ComplianceMapping, ComplianceRequirement)
        .join(ComplianceRequirement, ComplianceRequirement.id == ComplianceMapping.requirement_id)
        .where(
            ComplianceMapping.organisation_id == context.organisation_id,
            ComplianceMapping.product_id == product.id,
        )
        .order_by(ComplianceRequirement.sort_order)
    ).all()

    by_level: dict[str, int] = {}
    gaps: list[dict] = []
    covered = 0
    for mapping, requirement in rows:
        by_level[mapping.verification_level.value] = by_level.get(mapping.verification_level.value, 0) + 1
        has_evidence = bool(mapping.evidence_ids)
        if has_evidence:
            covered += 1
        if mapping.status in {
            ComplianceStatus.NOT_ASSESSED,
            ComplianceStatus.NON_COMPLIANT,
            ComplianceStatus.PARTIALLY_COMPLIANT,
        } or not has_evidence:
            gaps.append(
                {
                    "requirement_id": requirement.requirement_id,
                    "reference": requirement.reference,
                    "title": requirement.title,
                    "status": mapping.status.value,
                    "verification_level": mapping.verification_level.value,
                    "evidence_linked": len(mapping.evidence_ids),
                    "responsible_person": mapping.responsible_person,
                    "required_evidence": requirement.required_evidence,
                    "source_url": requirement.source_url,
                }
            )

    total = len(rows)
    return {
        "product_id": str(product.id),
        "product": product.name,
        "total_requirements": total,
        "evidence_linked": covered,
        "evidence_completeness_percent": round(covered / total * 100, 1) if total else 0.0,
        "verification_levels": by_level,
        "gap_count": len(gaps),
        "gaps": gaps,
        "note": (
            "Completeness counts records linked to a requirement. It does not mean an auditor "
            "will accept the evidence, and it is not a declaration of compliance."
        ),
        "disclaimer": DISCLAIMER,
    }


@router.get("/products/{product_id}/compliance/export")
def export_product_compliance(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_READ))],
    db: Annotated[Session, Depends(get_db)],
    format: Annotated[str, Query(pattern="^(json|csv)$")] = "json",
) -> Response:
    product = get_product(db, context.organisation_id, product_id)
    _ensure_mappings(db, context.organisation_id, product.id)
    db.commit()
    rows = db.execute(
        select(ComplianceMapping, ComplianceRequirement)
        .join(ComplianceRequirement, ComplianceRequirement.id == ComplianceMapping.requirement_id)
        .where(
            ComplianceMapping.organisation_id == context.organisation_id,
            ComplianceMapping.product_id == product.id,
        )
        .order_by(ComplianceRequirement.sort_order)
    ).all()
    payload = [
        {
            "requirement_id": requirement.requirement_id,
            "reference": requirement.reference,
            "title": requirement.title,
            "category": requirement.category.value,
            "status": mapping.status.value,
            "verification_level": mapping.verification_level.value,
            "evidence_ids": mapping.evidence_ids,
            "responsible_person": mapping.responsible_person,
            "notes": mapping.notes,
            "source_url": requirement.source_url,
            "last_verified_at": requirement.last_verified_at.isoformat()
            if requirement.last_verified_at
            else None,
        }
        for mapping, requirement in rows
    ]
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="compliance.exported",
        entity_type="product",
        entity_id=product.id,
        changes={"format": format, "rows": len(payload)},
    )
    db.commit()
    filename = f"cra-compliance-{product.name.replace(' ', '-').lower()}.{format}"
    if format == "csv":
        import csv
        import io

        buffer = io.StringIO()
        writer = csv.DictWriter(
            buffer,
            fieldnames=[
                "requirement_id",
                "reference",
                "title",
                "category",
                "status",
                "verification_level",
                "evidence_ids",
                "responsible_person",
                "notes",
                "source_url",
                "last_verified_at",
            ],
        )
        writer.writeheader()
        for row in payload:
            writer.writerow({**row, "evidence_ids": ";".join(row["evidence_ids"])})
        return Response(
            content=buffer.getvalue(),
            media_type="text/csv",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Report-Disclaimer": "Not a certification of compliance",
            },
        )
    import json

    return Response(
        content=json.dumps(
            {"product": product.name, "disclaimer": DISCLAIMER, "requirements": payload}, indent=2
        ),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Report-Disclaimer": "Not a certification of compliance",
        },
    )
