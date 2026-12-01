"""Evidence vault endpoints, including integrity verification."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import (
    OrgContext,
    PageParams,
    Permission,
    page_params,
    paginate,
    require_permission,
)
from app.api.v1.common import get_evidence, get_product
from app.core.errors import NotFoundError
from app.db.session import get_db
from app.models.enums import EvidenceType, EvidenceVerification
from app.models.security import Evidence
from app.schemas.api import EvidenceCreate, EvidenceOut, EvidenceVerifyOut, Page
from app.services.audit import record_audit
from app.services.evidence import store_evidence, verify_evidence

router = APIRouter(prefix="/evidence", tags=["evidence"])


@router.get("", response_model=Page[EvidenceOut])
def list_evidence(
    context: Annotated[OrgContext, Depends(require_permission(Permission.EVIDENCE_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    evidence_type: EvidenceType | None = None,
    product_id: uuid.UUID | None = None,
    verification: EvidenceVerification | None = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
) -> Page[EvidenceOut]:
    query = select(Evidence).where(Evidence.organisation_id == context.organisation_id)
    if evidence_type is not None:
        query = query.where(Evidence.evidence_type == evidence_type)
    if product_id:
        get_product(db, context.organisation_id, product_id)
        query = query.where(Evidence.product_id == product_id)
    if verification is not None:
        query = query.where(Evidence.verification_status == verification)
    if q:
        pattern = f"%{q.strip().lower()}%"
        query = query.where(
            or_(
                func.lower(Evidence.title).like(pattern),
                func.lower(Evidence.source).like(pattern),
            )
        )
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = db.execute(
        query.order_by(Evidence.collected_at.desc()).offset(params.offset).limit(params.page_size)
    ).scalars().all()
    return Page[EvidenceOut](
        **paginate([EvidenceOut.model_validate(row) for row in rows], total, params)
    )


@router.post("", response_model=EvidenceOut, status_code=status.HTTP_201_CREATED)
def create_evidence(
    payload: EvidenceCreate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.EVIDENCE_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> EvidenceOut:
    if payload.product_id is not None:
        get_product(db, context.organisation_id, payload.product_id)
    evidence = store_evidence(
        db,
        organisation_id=context.organisation_id,
        evidence_type=payload.evidence_type,
        title=payload.title,
        source=payload.source,
        source_url=payload.source_url,
        content=payload.content,
        product_id=payload.product_id,
        collection_method=payload.collection_method,
        content_type=payload.content_type,
        related_vulnerability_id=payload.related_vulnerability_id,
        related_assessment_id=payload.related_assessment_id,
        related_incident_id=payload.related_incident_id,
        created_by_id=context.user.id,
        metadata_extra=payload.metadata_extra,
    )
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="evidence.created",
        entity_type="evidence",
        entity_id=evidence.id,
        changes={"type": payload.evidence_type.value, "sha256": evidence.sha256},
    )
    db.commit()
    return EvidenceOut.model_validate(evidence)


@router.get("/{evidence_id}", response_model=EvidenceOut)
def get_evidence_detail(
    evidence_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.EVIDENCE_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> EvidenceOut:
    return EvidenceOut.model_validate(get_evidence(db, context.organisation_id, evidence_id))


@router.post("/{evidence_id}/verify", response_model=EvidenceVerifyOut)
def verify(
    evidence_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.EVIDENCE_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> EvidenceVerifyOut:
    evidence = get_evidence(db, context.organisation_id, evidence_id)
    try:
        intact, stored, computed = verify_evidence(db, evidence)
    except NotFoundError:
        raise
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="evidence.verified",
        entity_type="evidence",
        entity_id=evidence.id,
        changes={"intact": intact, "stored_sha256": stored, "computed_sha256": computed},
    )
    db.commit()
    return EvidenceVerifyOut(
        evidence_id=evidence.id,
        intact=intact,
        stored_sha256=stored,
        computed_sha256=computed,
        verification_status=evidence.verification_status,
        verified_at=evidence.verified_at,
    )
