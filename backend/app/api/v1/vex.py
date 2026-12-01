"""VEX statement endpoints with schema validation on every export."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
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
from app.api.v1.common import get_product, get_vex, get_vulnerability
from app.core.errors import NotFoundError, ValidationAppError
from app.db.session import get_db
from app.models.enums import EvidenceType, VEXStatus
from app.models.product import SBOMComponent
from app.models.security import VEXStatement, Vulnerability
from app.schemas.api import (
    Page,
    VEXCreate,
    VEXExportRequest,
    VEXOut,
    VEXUpdate,
    VEXValidationOut,
)
from app.services.audit import record_audit
from app.services.evidence import store_evidence
from app.services.vex import build_document, validate_document

router = APIRouter(prefix="/vex", tags=["vex"])


def _serialise(statement: VEXStatement, vulnerability: Vulnerability | None = None) -> VEXOut:
    payload = VEXOut.model_validate(statement)
    payload.vulnerability_identifier = (
        (vulnerability.cve_id or vulnerability.canonical_id) if vulnerability else None
    )
    return payload


def _load_component(db: Session, organisation_id: uuid.UUID, component_id: uuid.UUID | None) -> SBOMComponent | None:
    if component_id is None:
        return None
    component = db.get(SBOMComponent, component_id)
    if component is None or component.organisation_id != organisation_id:
        raise NotFoundError("Component not found")
    return component


@router.get("", response_model=Page[VEXOut])
def list_vex(
    context: Annotated[OrgContext, Depends(require_permission(Permission.VEX_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    product_id: uuid.UUID | None = None,
    status_filter: Annotated[VEXStatus | None, Query(alias="status")] = None,
) -> Page[VEXOut]:
    query = (
        select(VEXStatement, Vulnerability)
        .join(Vulnerability, Vulnerability.id == VEXStatement.vulnerability_id)
        .where(VEXStatement.organisation_id == context.organisation_id)
    )
    if product_id:
        get_product(db, context.organisation_id, product_id)
        query = query.where(VEXStatement.product_id == product_id)
    if status_filter is not None:
        query = query.where(VEXStatement.status == status_filter)
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = db.execute(
        query.order_by(VEXStatement.created_at.desc()).offset(params.offset).limit(params.page_size)
    ).all()
    return Page[VEXOut](
        **paginate([_serialise(statement, vulnerability) for statement, vulnerability in rows], total, params)
    )


@router.post("", response_model=VEXOut, status_code=status.HTTP_201_CREATED)
def create_vex(
    payload: VEXCreate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.VEX_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> VEXOut:
    product = get_product(db, context.organisation_id, payload.product_id)
    vulnerability = get_vulnerability(db, payload.vulnerability_id)
    component = _load_component(db, context.organisation_id, payload.component_id)

    statement = VEXStatement(
        organisation_id=context.organisation_id,
        product_id=product.id,
        vulnerability_id=vulnerability.id,
        component_id=payload.component_id,
        status=payload.status,
        justification=payload.justification,
        impact_statement=payload.impact_statement,
        action_statement=payload.action_statement,
        output_format=payload.output_format,
        author=payload.author or context.user.full_name,
        created_by_id=context.user.id,
        version="1",
    )
    document = build_document(
        statement=statement, product=product, vulnerability=vulnerability, component=component
    )
    valid, error = validate_document(document, statement.output_format)
    if not valid:
        raise ValidationAppError(f"Generated VEX document failed validation: {error}")
    statement.document = document
    db.add(statement)
    db.flush()

    store_evidence(
        db,
        organisation_id=context.organisation_id,
        evidence_type=EvidenceType.VEX,
        title=f"VEX {payload.status.value} statement for {vulnerability.canonical_id}",
        source="cra-compass-vex",
        content=__import__("json").dumps(document, indent=2),
        product_id=product.id,
        collection_method="vex-generation",
        content_type="application/json",
        related_vulnerability_id=vulnerability.id,
        created_by_id=context.user.id,
        metadata_extra={"vex_id": str(statement.id), "format": payload.output_format.value},
        persist_file=False,
    )
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="vex.created",
        entity_type="vex",
        entity_id=statement.id,
        changes={"status": payload.status.value, "vulnerability": vulnerability.canonical_id},
    )
    db.commit()
    return _serialise(statement, vulnerability)


@router.get("/{vex_id}", response_model=VEXOut)
def get_vex_detail(
    vex_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.VEX_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> VEXOut:
    statement = get_vex(db, context.organisation_id, vex_id)
    return _serialise(statement, db.get(Vulnerability, statement.vulnerability_id))


@router.patch("/{vex_id}", response_model=VEXOut)
def update_vex(
    vex_id: uuid.UUID,
    payload: VEXUpdate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.VEX_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> VEXOut:
    statement = get_vex(db, context.organisation_id, vex_id)
    changes = payload.model_dump(exclude_unset=True)
    for key, value in changes.items():
        if value is not None:
            setattr(statement, key, value)
    product = get_product(db, context.organisation_id, statement.product_id)
    vulnerability = get_vulnerability(db, statement.vulnerability_id)
    component = _load_component(db, context.organisation_id, statement.component_id)
    statement.version = str(int(statement.version or "1") + 1)
    document = build_document(
        statement=statement, product=product, vulnerability=vulnerability, component=component
    )
    valid, error = validate_document(document, statement.output_format)
    if not valid:
        raise ValidationAppError(f"Generated VEX document failed validation: {error}")
    statement.document = document
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="vex.updated",
        entity_type="vex",
        entity_id=statement.id,
        changes={key: str(value)[:200] for key, value in changes.items()},
    )
    db.commit()
    return _serialise(statement, vulnerability)


@router.post("/{vex_id}/export", response_model=VEXValidationOut)
def export_vex(
    vex_id: uuid.UUID,
    payload: VEXExportRequest,
    context: Annotated[OrgContext, Depends(require_permission(Permission.VEX_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> VEXValidationOut:
    statement = get_vex(db, context.organisation_id, vex_id)
    product = get_product(db, context.organisation_id, statement.product_id)
    vulnerability = get_vulnerability(db, statement.vulnerability_id)
    component = _load_component(db, context.organisation_id, statement.component_id)
    output_format = payload.output_format or statement.output_format
    document = build_document(
        statement=statement,
        product=product,
        vulnerability=vulnerability,
        component=component,
        output_format=output_format,
    )
    valid, error = validate_document(document, output_format)
    if not valid:
        raise ValidationAppError(f"VEX document failed schema validation: {error}")
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="vex.exported",
        entity_type="vex",
        entity_id=statement.id,
        changes={"format": output_format.value},
    )
    db.commit()
    return VEXValidationOut(valid=True, error=None, document=document)
