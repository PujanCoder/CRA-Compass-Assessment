"""CRA applicability/classification screening and the security release gate."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, PageParams, Permission, page_params, paginate, require_permission
from app.api.v1.common import get_product
from app.core.errors import NotFoundError, ValidationAppError
from app.db.session import get_db
from app.models.compliance import (
    CraProductCategory,
    ProductCraProfile,
    ReleaseAssessment,
    ReleasePolicy,
)
from app.models.enums import ReleaseStatus, ReviewStatus
from app.models.product import Product
from app.schemas.api import (
    CraCategoryOut,
    CraProfileFacts,
    CraProfileOut,
    CraProfilePage,
    CraProfileReview,
    MessageResponse,
    Page,
    ReleaseApprovalIn,
    ReleaseAssessmentIn,
    ReleaseAssessmentOut,
    ReleasePolicyIn,
    ReleasePolicyOut,
)
from app.services import cra_classification, release_gate
from app.services.audit import record_audit

router = APIRouter(tags=["cra"])

SCREENING_DISCLAIMER = (
    "This screening is a preliminary reading of Regulation (EU) 2024/2847 produced from the facts "
    "you declared. It is not a legal opinion, not a conformity assessment and not a declaration of "
    "conformity. A named reviewer must confirm it, and the legal text on EUR-Lex prevails."
)


def _profile_out(profile: ProductCraProfile, db: Session) -> CraProfileOut:
    out = CraProfileOut.model_validate(profile)
    if profile.category_id:
        category = db.get(CraProductCategory, profile.category_id)
        out.category = CraCategoryOut.model_validate(category) if category else None
    return out


def _categories(db: Session) -> list[CraProductCategory]:
    if db.scalar(select(CraProductCategory.id).limit(1)) is None:
        cra_classification.seed_categories(db)
        db.commit()
    return list(
        db.scalars(
            select(CraProductCategory).order_by(CraProductCategory.annex, CraProductCategory.item_number)
        )
    )


@router.get("/cra/categories", response_model=list[CraCategoryOut])
def list_categories(
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> list[CraCategoryOut]:
    """Annex III and Annex IV categories, transcribed verbatim from the Regulation."""
    return [CraCategoryOut.model_validate(category) for category in _categories(db)]


@router.get("/products/{product_id}/cra-profile", response_model=CraProfilePage)
def get_cra_profile(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> CraProfilePage:
    product = get_product(db, context.organisation_id, product_id)
    rows = list(
        db.scalars(
            select(ProductCraProfile)
            .where(
                ProductCraProfile.organisation_id == context.organisation_id,
                ProductCraProfile.product_id == product.id,
            )
            .order_by(ProductCraProfile.version.desc())
        )
    )
    current = next((row for row in rows if row.is_current), None)
    return CraProfilePage(
        current=_profile_out(current, db) if current else None,
        history=[_profile_out(row, db) for row in rows],
        disclaimer=SCREENING_DISCLAIMER,
    )


@router.post(
    "/products/{product_id}/cra-profile",
    response_model=CraProfileOut,
    status_code=status.HTTP_201_CREATED,
)
def create_cra_profile(
    product_id: uuid.UUID,
    payload: CraProfileFacts,
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> CraProfileOut:
    """Record the declared facts, re-run the screening and append a new version."""
    product = get_product(db, context.organisation_id, product_id)

    category = None
    if payload.category_id is not None:
        category = db.get(CraProductCategory, payload.category_id)
        if category is None:
            raise ValidationAppError("Unknown CRA product category")

    facts = cra_classification.Facts(
        economic_operator_role=payload.economic_operator_role,
        product_nature=payload.product_nature,
        has_data_connection=payload.has_data_connection,
        placed_on_eu_market=payload.placed_on_eu_market,
        commercial_activity=payload.commercial_activity,
        remote_data_processing=payload.remote_data_processing,
        foss_not_monetised=payload.foss_not_monetised,
        excluded_mdr=payload.excluded_mdr,
        excluded_ivdr=payload.excluded_ivdr,
        excluded_vehicles=payload.excluded_vehicles,
        excluded_aviation=payload.excluded_aviation,
        excluded_marine=payload.excluded_marine,
        excluded_spare_parts=payload.excluded_spare_parts,
        excluded_national_security=payload.excluded_national_security,
        harmonised_standards_applied=payload.harmonised_standards_applied,
        foss_documentation_public=payload.foss_documentation_public,
    )
    evaluation = cra_classification.evaluate(
        facts,
        category,
        declared_category_text=product.category,
        candidate_categories=_categories(db),
    )

    previous = list(
        db.scalars(
            select(ProductCraProfile).where(
                ProductCraProfile.organisation_id == context.organisation_id,
                ProductCraProfile.product_id == product.id,
            )
        )
    )
    for row in previous:
        row.is_current = False
    next_version = max((row.version for row in previous), default=0) + 1

    profile = ProductCraProfile(
        organisation_id=context.organisation_id,
        product_id=product.id,
        version=next_version,
        is_current=True,
        economic_operator_role=payload.economic_operator_role,
        product_nature=payload.product_nature,
        has_data_connection=payload.has_data_connection,
        placed_on_eu_market=payload.placed_on_eu_market,
        commercial_activity=payload.commercial_activity,
        remote_data_processing=payload.remote_data_processing,
        foss_not_monetised=payload.foss_not_monetised,
        excluded_mdr=payload.excluded_mdr,
        excluded_ivdr=payload.excluded_ivdr,
        excluded_vehicles=payload.excluded_vehicles,
        excluded_aviation=payload.excluded_aviation,
        excluded_marine=payload.excluded_marine,
        excluded_spare_parts=payload.excluded_spare_parts,
        excluded_national_security=payload.excluded_national_security,
        category_id=category.id if category else None,
        harmonised_standards_applied=payload.harmonised_standards_applied,
        foss_documentation_public=payload.foss_documentation_public,
        applicability=evaluation.applicability,
        classification=evaluation.classification,
        conformity_route=evaluation.conformity_route,
        confidence=evaluation.confidence,
        reasoning=evaluation.reasoning,
        open_questions=evaluation.open_questions,
        missing_information=evaluation.missing_information,
        review_status=ReviewStatus.PENDING,
        created_by_id=context.user.id,
        source_url=cra_classification.SOURCE_URL,
        source_document_version=cra_classification.DOCUMENT_VERSION,
    )
    db.add(profile)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="cra.profile.created",
        entity_type="product",
        entity_id=product.id,
        changes={
            "version": next_version,
            "applicability": evaluation.applicability.value,
            "classification": evaluation.classification.value,
            "conformity_route": evaluation.conformity_route.value,
            "notes": payload.notes,
        },
    )
    db.commit()
    db.refresh(profile)
    return _profile_out(profile, db)


@router.post("/products/{product_id}/cra-profile/review", response_model=CraProfileOut)
def review_cra_profile(
    product_id: uuid.UUID,
    payload: CraProfileReview,
    context: Annotated[OrgContext, Depends(require_permission(Permission.REPORT_APPROVE))],
    db: Annotated[Session, Depends(get_db)],
) -> CraProfileOut:
    """Record a human decision on the current screening.  Never automatic."""
    product = get_product(db, context.organisation_id, product_id)
    profile = db.execute(
        select(ProductCraProfile).where(
            ProductCraProfile.organisation_id == context.organisation_id,
            ProductCraProfile.product_id == product.id,
            ProductCraProfile.is_current.is_(True),
        )
    ).scalar_one_or_none()
    if profile is None:
        raise NotFoundError("No CRA profile has been recorded for this product")

    if payload.decision not in {ReviewStatus.APPROVED, ReviewStatus.REJECTED, ReviewStatus.CHANGES_REQUESTED}:
        raise ValidationAppError("Decision must be approved, rejected or changes_requested")

    profile.review_status = payload.decision
    profile.reviewer_notes = payload.notes
    profile.reviewed_by_id = context.user.id
    profile.reviewed_at = datetime.now(UTC)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action=f"cra.profile.{payload.decision.value}",
        entity_type="product",
        entity_id=product.id,
        changes={
            "version": profile.version,
            "self_reviewed": profile.created_by_id == context.user.id,
            "notes": payload.notes,
        },
    )
    db.commit()
    db.refresh(profile)
    return _profile_out(profile, db)


# ---------------------------------------------------------------------------
# Release gate
# ---------------------------------------------------------------------------


def _policy_or_default(
    db: Session, organisation_id: uuid.UUID, policy_id: uuid.UUID | None
) -> ReleasePolicy:
    if policy_id is not None:
        policy = db.execute(
            select(ReleasePolicy).where(
                ReleasePolicy.id == policy_id, ReleasePolicy.organisation_id == organisation_id
            )
        ).scalar_one_or_none()
        if policy is None:
            raise NotFoundError("Release policy not found")
        return policy
    policy = db.execute(
        select(ReleasePolicy).where(
            ReleasePolicy.organisation_id == organisation_id, ReleasePolicy.is_default.is_(True)
        )
    ).scalar_one_or_none()
    if policy is not None:
        return policy
    policy = release_gate.default_policy(organisation_id)
    db.add(policy)
    db.flush()
    return policy


@router.get("/release-policies", response_model=list[ReleasePolicyOut])
def list_release_policies(
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> list[ReleasePolicyOut]:
    _policy_or_default(db, context.organisation_id, None)
    db.commit()
    rows = db.scalars(
        select(ReleasePolicy)
        .where(ReleasePolicy.organisation_id == context.organisation_id)
        .order_by(ReleasePolicy.created_at)
    )
    return [ReleasePolicyOut.model_validate(row) for row in rows]


@router.post(
    "/release-policies", response_model=ReleasePolicyOut, status_code=status.HTTP_201_CREATED
)
def create_release_policy(
    payload: ReleasePolicyIn,
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> ReleasePolicyOut:
    existing = db.execute(
        select(ReleasePolicy).where(
            ReleasePolicy.organisation_id == context.organisation_id,
            ReleasePolicy.name == payload.name,
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise ValidationAppError("A release policy with that name already exists")

    if payload.is_default:
        for row in db.scalars(
            select(ReleasePolicy).where(ReleasePolicy.organisation_id == context.organisation_id)
        ):
            row.is_default = False

    policy = ReleasePolicy(
        organisation_id=context.organisation_id,
        created_by_id=context.user.id,
        **payload.model_dump(),
    )
    db.add(policy)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="release_policy.created",
        entity_type="release_policy",
        entity_id=policy.id,
        changes=payload.model_dump(),
    )
    db.commit()
    db.refresh(policy)
    return ReleasePolicyOut.model_validate(policy)


@router.patch("/release-policies/{policy_id}", response_model=ReleasePolicyOut)
def update_release_policy(
    policy_id: uuid.UUID,
    payload: ReleasePolicyIn,
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> ReleasePolicyOut:
    policy = db.execute(
        select(ReleasePolicy).where(
            ReleasePolicy.id == policy_id, ReleasePolicy.organisation_id == context.organisation_id
        )
    ).scalar_one_or_none()
    if policy is None:
        raise NotFoundError("Release policy not found")

    if payload.is_default and not policy.is_default:
        for row in db.scalars(
            select(ReleasePolicy).where(ReleasePolicy.organisation_id == context.organisation_id)
        ):
            row.is_default = False

    for key, value in payload.model_dump().items():
        setattr(policy, key, value)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="release_policy.updated",
        entity_type="release_policy",
        entity_id=policy.id,
        changes=payload.model_dump(),
    )
    db.commit()
    db.refresh(policy)
    return ReleasePolicyOut.model_validate(policy)


@router.get("/products/{product_id}/release-assessments", response_model=list[ReleaseAssessmentOut])
def list_product_release_assessments(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> list[ReleaseAssessmentOut]:
    product = get_product(db, context.organisation_id, product_id)
    rows = db.scalars(
        select(ReleaseAssessment)
        .where(
            ReleaseAssessment.organisation_id == context.organisation_id,
            ReleaseAssessment.product_id == product.id,
        )
        .order_by(ReleaseAssessment.created_at.desc())
    )
    out = []
    for row in rows:
        item = ReleaseAssessmentOut.model_validate(row)
        item.product_name = product.name
        out.append(item)
    return out


@router.post(
    "/products/{product_id}/release-assessments",
    response_model=ReleaseAssessmentOut,
    status_code=status.HTTP_201_CREATED,
)
def evaluate_release(
    product_id: uuid.UUID,
    payload: ReleaseAssessmentIn,
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> ReleaseAssessmentOut:
    """Run the gate.  The result is a record; it never releases anything."""
    product = get_product(db, context.organisation_id, product_id)
    policy = _policy_or_default(db, context.organisation_id, payload.policy_id)

    result = release_gate.evaluate(
        db,
        organisation_id=context.organisation_id,
        product=product,
        product_version=payload.product_version,
        policy=policy,
        accepted_risks=payload.accepted_risks,
    )
    assessment = ReleaseAssessment(
        organisation_id=context.organisation_id,
        product_id=product.id,
        product_version=payload.product_version,
        policy_id=policy.id,
        status=result["status"],
        checks=result["checks"],
        summary=result["summary"],
        metrics=result["metrics"],
        accepted_risks=payload.accepted_risks,
        created_by_id=context.user.id,
    )
    db.add(assessment)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="release_assessment.created",
        entity_type="product",
        entity_id=product.id,
        changes={
            "product_version": payload.product_version,
            "status": result["status"].value,
            "policy": policy.name,
        },
    )
    db.commit()
    db.refresh(assessment)
    out = ReleaseAssessmentOut.model_validate(assessment)
    out.product_name = product.name
    return out


@router.get("/release-assessments", response_model=Page[ReleaseAssessmentOut])
def list_release_assessments(
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_READ))],
    db: Annotated[Session, Depends(get_db)],
    params: Annotated[PageParams, Depends(page_params)],
    status_filter: Annotated[ReleaseStatus | None, Query(alias="status")] = None,
) -> Page[ReleaseAssessmentOut]:
    query = select(ReleaseAssessment).where(
        ReleaseAssessment.organisation_id == context.organisation_id
    )
    if status_filter is not None:
        query = query.where(ReleaseAssessment.status == status_filter)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = list(
        db.scalars(
            query.order_by(ReleaseAssessment.created_at.desc())
            .offset((params.page - 1) * params.page_size)
            .limit(params.page_size)
        )
    )
    names = {
        product.id: product.name
        for product in db.scalars(
            select(Product).where(Product.id.in_({row.product_id for row in rows}))
        )
    }
    items: list[ReleaseAssessmentOut] = []
    for row in rows:
        item = ReleaseAssessmentOut.model_validate(row)
        item.product_name = names.get(row.product_id)
        items.append(item)
    return Page[ReleaseAssessmentOut](**paginate(items, total, params))


@router.post("/release-assessments/{assessment_id}/approve", response_model=ReleaseAssessmentOut)
def approve_release(
    assessment_id: uuid.UUID,
    payload: ReleaseApprovalIn,
    context: Annotated[OrgContext, Depends(require_permission(Permission.REPORT_APPROVE))],
    db: Annotated[Session, Depends(get_db)],
) -> ReleaseAssessmentOut:
    assessment = db.execute(
        select(ReleaseAssessment).where(
            ReleaseAssessment.id == assessment_id,
            ReleaseAssessment.organisation_id == context.organisation_id,
        )
    ).scalar_one_or_none()
    if assessment is None:
        raise NotFoundError("Release assessment not found")

    if assessment.status not in {
        ReleaseStatus.READY,
        ReleaseStatus.READY_WITH_ACCEPTED_RISKS,
    }:
        raise ValidationAppError(
            "Only an assessment that passed every blocking check can be approved"
        )

    assessment.status = ReleaseStatus.APPROVED
    assessment.approved_by_id = context.user.id
    assessment.approved_at = datetime.now(UTC)
    assessment.approval_notes = payload.notes
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="release_assessment.approved",
        entity_type="product",
        entity_id=assessment.product_id,
        changes={
            "assessment_id": str(assessment.id),
            "product_version": assessment.product_version,
            "self_approved": assessment.created_by_id == context.user.id,
        },
    )
    db.commit()
    db.refresh(assessment)
    return ReleaseAssessmentOut.model_validate(assessment)


@router.get("/cra/source", response_model=MessageResponse)
def cra_source(
    context: Annotated[OrgContext, Depends(require_permission(Permission.COMPLIANCE_READ))],
) -> MessageResponse:
    return MessageResponse(
        message=f"{cra_classification.DOCUMENT_VERSION} — {cra_classification.SOURCE_URL}"
    )
