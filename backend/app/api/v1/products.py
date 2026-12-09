"""Product management endpoints."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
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
from app.db.session import get_db
from app.models.compliance import AuditLog
from app.models.enums import ProductStatus, ReviewStatus, Severity
from app.models.product import Product, ProductVersion, SBOM
from app.models.security import ExploitabilityAssessment, ProductVulnerability, Vulnerability
from app.schemas.api import (
    MessageResponse,
    Page,
    ProductCreate,
    ProductHistoryEntry,
    ProductOut,
    ProductUpdate,
    ProductVersionCreate,
    ProductVersionOut,
)
from app.services.audit import record_audit

router = APIRouter(prefix="/products", tags=["products"])


def _counts(db: Session, organisation_id: uuid.UUID) -> dict[str, dict[uuid.UUID, int]]:
    sboms: dict[uuid.UUID, int] = dict(
        db.execute(
            select(SBOM.product_id, func.count())
            .where(SBOM.organisation_id == organisation_id)
            .group_by(SBOM.product_id)
        ).tuples().all()
    )
    vulnerabilities: dict[uuid.UUID, int] = dict(
        db.execute(
            select(
                ProductVulnerability.product_id,
                func.count(func.distinct(ProductVulnerability.vulnerability_id)),
            )
            .where(ProductVulnerability.organisation_id == organisation_id)
            .group_by(ProductVulnerability.product_id)
        ).tuples().all()
    )
    critical: dict[uuid.UUID, int] = dict(
        db.execute(
            select(
                ProductVulnerability.product_id,
                func.count(func.distinct(ProductVulnerability.vulnerability_id)),
            )
            .join(Vulnerability, Vulnerability.id == ProductVulnerability.vulnerability_id)
            .where(
                ProductVulnerability.organisation_id == organisation_id,
                Vulnerability.severity == Severity.CRITICAL,
            )
            .group_by(ProductVulnerability.product_id)
        ).tuples().all()
    )
    open_assessments: dict[uuid.UUID, int] = dict(
        db.execute(
            select(ExploitabilityAssessment.product_id, func.count())
            .where(
                ExploitabilityAssessment.organisation_id == organisation_id,
                ExploitabilityAssessment.review_status == ReviewStatus.PENDING,
            )
            .group_by(ExploitabilityAssessment.product_id)
        ).tuples().all()
    )
    return {
        "sboms": sboms,
        "vulnerabilities": vulnerabilities,
        "critical": critical,
        "assessments": open_assessments,
    }


def _serialise(product: Product, counts: dict[str, dict[uuid.UUID, int]]) -> ProductOut:
    data = ProductOut.model_validate(product)
    data.sbom_count = counts["sboms"].get(product.id, 0)
    data.vulnerability_count = counts["vulnerabilities"].get(product.id, 0)
    data.critical_count = counts["critical"].get(product.id, 0)
    data.open_assessments = counts["assessments"].get(product.id, 0)
    return data


@router.get("", response_model=Page[ProductOut])
def list_products(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    q: Annotated[str | None, Query(max_length=200)] = None,
    status_filter: Annotated[ProductStatus | None, Query(alias="status")] = None,
    sort: Annotated[str, Query(pattern="^(name|created_at|updated_at|version)$")] = "created_at",
    order: Annotated[str, Query(pattern="^(asc|desc)$")] = "desc",
) -> Page[ProductOut]:
    query = select(Product).where(Product.organisation_id == context.organisation_id)
    if q:
        pattern = f"%{q.strip().lower()}%"
        query = query.where(
            or_(
                func.lower(Product.name).like(pattern),
                func.lower(func.coalesce(Product.description, "")).like(pattern),
                func.lower(func.coalesce(Product.manufacturer, "")).like(pattern),
            )
        )
    if status_filter is not None:
        query = query.where(Product.status == status_filter)
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    column = getattr(Product, sort)
    query = query.order_by(column.desc() if order == "desc" else column.asc())
    products = db.execute(query.offset(params.offset).limit(params.page_size)).scalars().all()
    counts = _counts(db, context.organisation_id)
    return Page[ProductOut](
        **paginate([_serialise(product, counts) for product in products], total, params)
    )


@router.post("", response_model=ProductOut, status_code=status.HTTP_201_CREATED)
def create_product(
    payload: ProductCreate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> ProductOut:
    product = Product(
        organisation_id=context.organisation_id,
        owner_id=context.user.id,
        **payload.model_dump(),
    )
    db.add(product)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        from app.core.errors import ConflictError

        raise ConflictError(
            "A product with this name and version already exists in the organisation"
        ) from exc
    db.add(
        ProductVersion(
            product_id=product.id,
            version=product.version,
            release_date=product.release_date,
            is_current=True,
        )
    )
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="product.created",
        entity_type="product",
        entity_id=product.id,
        changes={"name": product.name, "version": product.version},
    )
    db.commit()
    return _serialise(product, _counts(db, context.organisation_id))


@router.get("/{product_id}", response_model=ProductOut)
def get_product_detail(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> ProductOut:
    product = get_product(db, context.organisation_id, product_id)
    return _serialise(product, _counts(db, context.organisation_id))


@router.patch("/{product_id}", response_model=ProductOut)
def update_product(
    product_id: uuid.UUID,
    payload: ProductUpdate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> ProductOut:
    product = get_product(db, context.organisation_id, product_id)
    changes = payload.model_dump(exclude_unset=True)
    for key, value in changes.items():
        setattr(product, key, value)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        from app.core.errors import ConflictError

        raise ConflictError("Another product already uses this name and version") from exc
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="product.updated",
        entity_type="product",
        entity_id=product.id,
        changes={key: str(value) for key, value in changes.items()},
    )
    db.commit()
    return _serialise(product, _counts(db, context.organisation_id))


@router.post("/{product_id}/archive", response_model=ProductOut)
def archive_product(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> ProductOut:
    product = get_product(db, context.organisation_id, product_id)
    product.status = ProductStatus.ARCHIVED
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="product.archived",
        entity_type="product",
        entity_id=product.id,
    )
    db.commit()
    return _serialise(product, _counts(db, context.organisation_id))


@router.delete("/{product_id}", response_model=MessageResponse)
def delete_product(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> MessageResponse:
    product = get_product(db, context.organisation_id, product_id)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="product.deleted",
        entity_type="product",
        entity_id=product.id,
        changes={"name": product.name, "version": product.version},
    )
    db.delete(product)
    db.commit()
    return MessageResponse(message="Product deleted")


@router.get("/{product_id}/history", response_model=list[ProductHistoryEntry])
def product_history(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[ProductHistoryEntry]:
    product = get_product(db, context.organisation_id, product_id)
    entries = db.execute(
        select(AuditLog)
        .where(
            AuditLog.organisation_id == context.organisation_id,
            AuditLog.entity_type == "product",
            AuditLog.entity_id == str(product.id),
        )
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
    ).scalars().all()
    return [
        ProductHistoryEntry(
            id=entry.id,
            action=entry.action,
            actor_email=entry.actor_email,
            created_at=entry.created_at,
            changes=entry.changes,
        )
        for entry in entries
    ]


@router.get("/{product_id}/versions", response_model=list[ProductVersionOut])
def list_versions(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> list[ProductVersionOut]:
    product = get_product(db, context.organisation_id, product_id)
    versions = db.execute(
        select(ProductVersion)
        .where(ProductVersion.product_id == product.id)
        .order_by(ProductVersion.created_at.desc())
    ).scalars().all()
    return [ProductVersionOut.model_validate(version) for version in versions]


@router.post("/{product_id}/versions", response_model=ProductVersionOut, status_code=status.HTTP_201_CREATED)
def create_version(
    product_id: uuid.UUID,
    payload: ProductVersionCreate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> ProductVersionOut:
    product = get_product(db, context.organisation_id, product_id)
    if payload.is_current:
        for version in db.execute(
            select(ProductVersion).where(ProductVersion.product_id == product.id)
        ).scalars():
            version.is_current = False
    version = ProductVersion(product_id=product.id, **payload.model_dump())
    db.add(version)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        from app.core.errors import ConflictError

        raise ConflictError("This product version already exists") from exc
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="product.version_created",
        entity_type="product",
        entity_id=product.id,
        changes={"version": payload.version},
    )
    db.commit()
    return ProductVersionOut.model_validate(version)
