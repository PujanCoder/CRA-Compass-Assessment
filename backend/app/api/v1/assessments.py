"""Exploitability assessment endpoints."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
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
from app.api.v1.common import get_assessment, get_product, get_vulnerability
from app.core.errors import NotFoundError, PermissionDeniedError, ValidationAppError
from app.db.session import get_db
from app.models.enums import AssessmentStatus, ReviewStatus
from app.models.product import SBOMComponent
from app.models.security import ExploitabilityAssessment, ProductVulnerability, Vulnerability
from app.schemas.api import (
    AssessmentCreate,
    AssessmentOut,
    AssessmentReviewRequest,
    AssessmentUpdate,
    Page,
)
from app.services.audit import record_audit, notify
from app.models.enums import NotificationType, Severity

router = APIRouter(prefix="/assessments", tags=["assessments"])

VALID_TRANSITIONS: dict[AssessmentStatus, set[AssessmentStatus]] = {
    AssessmentStatus.CONFIRMED_AFFECTED: {
        AssessmentStatus.POTENTIALLY_AFFECTED,
        AssessmentStatus.NOT_AFFECTED,
        AssessmentStatus.UNDER_INVESTIGATION,
        AssessmentStatus.CONFIRMED_AFFECTED,
    },
    AssessmentStatus.POTENTIALLY_AFFECTED: {
        AssessmentStatus.CONFIRMED_AFFECTED,
        AssessmentStatus.NOT_AFFECTED,
        AssessmentStatus.UNDER_INVESTIGATION,
        AssessmentStatus.INSUFFICIENT_EVIDENCE,
        AssessmentStatus.POTENTIALLY_AFFECTED,
    },
    AssessmentStatus.NOT_AFFECTED: {
        AssessmentStatus.UNDER_INVESTIGATION,
        AssessmentStatus.POTENTIALLY_AFFECTED,
        AssessmentStatus.CONFIRMED_AFFECTED,
        AssessmentStatus.NOT_AFFECTED,
    },
    AssessmentStatus.UNDER_INVESTIGATION: set(AssessmentStatus),
    AssessmentStatus.INSUFFICIENT_EVIDENCE: {
        AssessmentStatus.UNDER_INVESTIGATION,
        AssessmentStatus.POTENTIALLY_AFFECTED,
        AssessmentStatus.CONFIRMED_AFFECTED,
        AssessmentStatus.NOT_AFFECTED,
        AssessmentStatus.INSUFFICIENT_EVIDENCE,
    },
}


def _serialise(assessment: ExploitabilityAssessment, vulnerability: Vulnerability | None = None) -> AssessmentOut:
    payload = AssessmentOut.model_validate(assessment)
    payload.vulnerability_identifier = (
        (vulnerability.cve_id or vulnerability.canonical_id) if vulnerability else None
    )
    return payload


@router.get("", response_model=Page[AssessmentOut])
def list_assessments(
    context: Annotated[OrgContext, Depends(require_permission(Permission.ASSESSMENT_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    product_id: uuid.UUID | None = None,
    vulnerability_id: uuid.UUID | None = None,
    status_filter: Annotated[AssessmentStatus | None, Query(alias="status")] = None,
    review_status: ReviewStatus | None = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
) -> Page[AssessmentOut]:
    query = (
        select(ExploitabilityAssessment, Vulnerability)
        .join(Vulnerability, Vulnerability.id == ExploitabilityAssessment.vulnerability_id)
        .where(ExploitabilityAssessment.organisation_id == context.organisation_id)
    )
    if product_id:
        get_product(db, context.organisation_id, product_id)
        query = query.where(ExploitabilityAssessment.product_id == product_id)
    if vulnerability_id:
        query = query.where(ExploitabilityAssessment.vulnerability_id == vulnerability_id)
    if status_filter is not None:
        query = query.where(ExploitabilityAssessment.status == status_filter)
    if review_status is not None:
        query = query.where(ExploitabilityAssessment.review_status == review_status)
    if q:
        pattern = f"%{q.strip().lower()}%"
        query = query.where(
            or_(
                func.lower(Vulnerability.canonical_id).like(pattern),
                func.lower(func.coalesce(Vulnerability.summary, "")).like(pattern),
            )
        )
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = db.execute(
        query.order_by(ExploitabilityAssessment.created_at.desc())
        .offset(params.offset)
        .limit(params.page_size)
    ).all()
    return Page[AssessmentOut](
        **paginate([_serialise(assessment, vulnerability) for assessment, vulnerability in rows], total, params)
    )


@router.post("", response_model=AssessmentOut, status_code=status.HTTP_201_CREATED)
def create_assessment(
    payload: AssessmentCreate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.ASSESSMENT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> AssessmentOut:
    product = get_product(db, context.organisation_id, payload.product_id)
    vulnerability = get_vulnerability(db, payload.vulnerability_id)
    if payload.component_id is not None:
        component = db.get(SBOMComponent, payload.component_id)
        if component is None or component.organisation_id != context.organisation_id:
            raise NotFoundError("Component not found")

    existing = db.execute(
        select(ExploitabilityAssessment).where(
            ExploitabilityAssessment.organisation_id == context.organisation_id,
            ExploitabilityAssessment.product_id == product.id,
            ExploitabilityAssessment.vulnerability_id == vulnerability.id,
            ExploitabilityAssessment.component_id == payload.component_id,
        )
    ).scalar_one_or_none()

    association = db.execute(
        select(ProductVulnerability).where(
            ProductVulnerability.organisation_id == context.organisation_id,
            ProductVulnerability.product_id == product.id,
            ProductVulnerability.vulnerability_id == vulnerability.id,
        )
    ).scalars().first()

    now = datetime.now(UTC)
    if existing is None:
        assessment = ExploitabilityAssessment(
            organisation_id=context.organisation_id,
            product_id=product.id,
            vulnerability_id=vulnerability.id,
            component_id=payload.component_id,
            product_vulnerability_id=association.id if association else None,
            status=payload.status,
            confidence=payload.confidence,
            reachability=payload.reachability,
            reasoning=payload.reasoning,
            factors={"auto_generated": False, "manual": True},
            evidence_refs=payload.evidence_refs,
            source_refs=payload.source_refs,
            analyst_notes=payload.analyst_notes,
            assessed_by_id=context.user.id,
            assessed_at=now,
            review_status=ReviewStatus.PENDING,
        )
        db.add(assessment)
        action = "assessment.created"
    else:
        assessment = existing
        assessment.status = payload.status
        assessment.confidence = payload.confidence
        assessment.reachability = payload.reachability
        assessment.reasoning = payload.reasoning
        assessment.evidence_refs = payload.evidence_refs
        assessment.source_refs = payload.source_refs
        assessment.analyst_notes = payload.analyst_notes
        assessment.assessed_by_id = context.user.id
        assessment.assessed_at = now
        assessment.review_status = ReviewStatus.PENDING
        assessment.factors = {**assessment.factors, "auto_generated": False, "manual": True}
        action = "assessment.updated"
    db.flush()
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action=action,
        entity_type="assessment",
        entity_id=assessment.id,
        changes={
            "status": assessment.status.value,
            "confidence": assessment.confidence.value,
            "vulnerability": vulnerability.canonical_id,
        },
    )
    db.commit()
    return _serialise(assessment, vulnerability)


@router.get("/{assessment_id}", response_model=AssessmentOut)
def get_assessment_detail(
    assessment_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.ASSESSMENT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> AssessmentOut:
    assessment = get_assessment(db, context.organisation_id, assessment_id)
    return _serialise(assessment, db.get(Vulnerability, assessment.vulnerability_id))


@router.patch("/{assessment_id}", response_model=AssessmentOut)
def update_assessment(
    assessment_id: uuid.UUID,
    payload: AssessmentUpdate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.ASSESSMENT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> AssessmentOut:
    assessment = get_assessment(db, context.organisation_id, assessment_id)
    changes = payload.model_dump(exclude_unset=True)
    raw_status = changes.get("status")
    if raw_status is not None:
        target = AssessmentStatus(raw_status)
        if target not in VALID_TRANSITIONS.get(assessment.status, set()):
            raise ValidationAppError(
                f"Invalid assessment transition from '{assessment.status.value}' to '{target.value}'"
            )
        assessment.status = target
    for key in ("confidence", "reachability", "reasoning", "analyst_notes", "evidence_refs"):
        if key in changes and changes[key] is not None:
            setattr(assessment, key, changes[key])
    assessment.assessed_by_id = context.user.id
    assessment.assessed_at = datetime.now(UTC)
    assessment.review_status = ReviewStatus.PENDING
    assessment.factors = {**assessment.factors, "auto_generated": False, "manual": True}
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="assessment.updated",
        entity_type="assessment",
        entity_id=assessment.id,
        changes={key: str(value)[:200] for key, value in changes.items()},
    )
    db.commit()
    return _serialise(assessment, db.get(Vulnerability, assessment.vulnerability_id))


@router.post("/{assessment_id}/review", response_model=AssessmentOut)
def review_assessment(
    assessment_id: uuid.UUID,
    payload: AssessmentReviewRequest,
    context: Annotated[OrgContext, Depends(require_permission(Permission.ASSESSMENT_REVIEW))],
    db: Annotated[Session, Depends(get_db)],
) -> AssessmentOut:
    assessment = get_assessment(db, context.organisation_id, assessment_id)
    if assessment.assessed_by_id == context.user.id and not context.user.is_superadmin:
        raise PermissionDeniedError("An assessment cannot be reviewed by the analyst who created it")
    assessment.review_status = payload.decision
    assessment.review_comment = payload.comment
    assessment.reviewer_id = context.user.id
    assessment.reviewed_at = datetime.now(UTC)
    vulnerability = db.get(Vulnerability, assessment.vulnerability_id)

    if payload.decision is ReviewStatus.APPROVED and assessment.status is AssessmentStatus.NOT_AFFECTED:
        # An approved not-affected decision closes the associated finding, which is
        # what moves the remediation-progress metric.
        association = db.execute(
            select(ProductVulnerability).where(
                ProductVulnerability.organisation_id == context.organisation_id,
                ProductVulnerability.product_id == assessment.product_id,
                ProductVulnerability.vulnerability_id == assessment.vulnerability_id,
                ProductVulnerability.component_id == assessment.component_id,
            )
        ).scalar_one_or_none()
        if association is not None:
            association.status = "resolved"
            association.resolved_at = datetime.now(UTC)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="assessment.reviewed",
        entity_type="assessment",
        entity_id=assessment.id,
        changes={
            "decision": payload.decision.value,
            "vulnerability": vulnerability.canonical_id if vulnerability else None,
        },
    )
    notify(
        db,
        organisation_id=context.organisation_id,
        notification_type=NotificationType.REVIEW_REMINDER,
        severity=Severity.LOW,
        title=f"Assessment {payload.decision.value}",
        message=(
            f"{context.user.full_name} set the assessment for "
            f"{vulnerability.canonical_id if vulnerability else 'a vulnerability'} to "
            f"{payload.decision.value}."
        ),
        link="/assessments",
    )
    db.commit()
    return _serialise(assessment, vulnerability)
