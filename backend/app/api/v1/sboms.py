"""SBOM upload, generation and component inventory endpoints."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile, status
from fastapi.responses import FileResponse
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
from app.api.v1.common import get_product, get_sbom
from app.core.config import settings
from app.core.errors import NotFoundError, UploadRejectedError, ValidationAppError
from app.db.session import get_db
from app.models.enums import SBOMFormat, SBOMSource, SBOMStatus
from app.models.product import ComponentDependency, SBOM, SBOMComponent
from app.schemas.api import (
    ComponentOut,
    DependencyOut,
    GenerateSBOMRequest,
    GenerateSBOMResponse,
    Page,
    SBOMDetail,
    SBOMOut,
    ToolStatusOut,
)
from app.services.audit import record_audit
from app.services.sbom_generator import (
    GenerationError,
    generate_sbom,
    generate_with_cdxgen,
    tool_status,
)
from app.services.sbom_ingest import ingest_sbom, serialise_component
from app.services.sbom_parser import SBOMValidationError

router = APIRouter(prefix="/sboms", tags=["sbom"])


def _sbom_out(sbom: SBOM) -> SBOMOut:
    return SBOMOut.model_validate(sbom)


async def _read_upload(file: UploadFile) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > settings.max_upload_bytes:
            raise UploadRejectedError(
                f"Upload exceeds the {settings.max_upload_mb} MB limit",
                code="upload_too_large",
            )
        chunks.append(chunk)
    return b"".join(chunks)


@router.get("", response_model=Page[SBOMOut])
def list_sboms(
    context: Annotated[OrgContext, Depends(require_permission(Permission.SBOM_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    product_id: uuid.UUID | None = None,
    format_filter: Annotated[SBOMFormat | None, Query(alias="format")] = None,
    status_filter: Annotated[SBOMStatus | None, Query(alias="status")] = None,
) -> Page[SBOMOut]:
    query = select(SBOM).where(SBOM.organisation_id == context.organisation_id)
    if product_id:
        get_product(db, context.organisation_id, product_id)
        query = query.where(SBOM.product_id == product_id)
    if format_filter is not None:
        query = query.where(SBOM.format == format_filter)
    if status_filter is not None:
        query = query.where(SBOM.status == status_filter)
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = db.execute(
        query.order_by(SBOM.created_at.desc()).offset(params.offset).limit(params.page_size)
    ).scalars().all()
    return Page[SBOMOut](**paginate([_sbom_out(row) for row in rows], total, params))


@router.post("/upload", response_model=SBOMOut, status_code=status.HTTP_201_CREATED)
async def upload_sbom(
    context: Annotated[OrgContext, Depends(require_permission(Permission.SBOM_WRITE))],
    db: Annotated[Session, Depends(get_db)],
    file: Annotated[UploadFile, File(description="CycloneDX or SPDX document")],
    product_id: Annotated[uuid.UUID, Form()],
    product_version_id: Annotated[uuid.UUID | None, Form()] = None,
) -> SBOMOut:
    product = get_product(db, context.organisation_id, product_id)
    data = await _read_upload(file)
    try:
        sbom, _ = ingest_sbom(
            db,
            organisation_id=context.organisation_id,
            product=product,
            data=data,
            filename=file.filename,
            actor_id=context.user.id,
            source=SBOMSource.UPLOAD,
            product_version_id=product_version_id,
        )
    except SBOMValidationError as exc:
        record_audit(
            db,
            organisation_id=context.organisation_id,
            actor=context.user,
            action="sbom.upload_rejected",
            entity_type="product",
            entity_id=product.id,
            changes={"reason": str(exc)[:500], "filename": (file.filename or "")[:200]},
        )
        db.commit()
        raise UploadRejectedError(str(exc)) from exc
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="sbom.uploaded",
        entity_type="sbom",
        entity_id=sbom.id,
        changes={
            "format": sbom.format.value,
            "components": sbom.component_count,
            "sha256": sbom.sha256,
            "filename": sbom.filename,
        },
    )
    db.commit()
    return _sbom_out(sbom)


@router.get("/tools", response_model=list[ToolStatusOut])
def generator_tools(
    context: Annotated[OrgContext, Depends(require_permission(Permission.SBOM_READ))],
) -> list[ToolStatusOut]:
    return [
        ToolStatusOut(
            name=status.name,
            available=status.available,
            path=status.path,
            version=status.version,
            install_hint=status.install_hint,
        )
        for status in tool_status()
    ]


@router.post("/generate", response_model=GenerateSBOMResponse, status_code=status.HTTP_201_CREATED)
def generate(
    payload: GenerateSBOMRequest,
    context: Annotated[OrgContext, Depends(require_permission(Permission.SBOM_WRITE))],
    db: Annotated[Session, Depends(get_db)],
    product_id: Annotated[uuid.UUID, Query()],
) -> GenerateSBOMResponse:
    product = get_product(db, context.organisation_id, product_id)
    try:
        if payload.tool == "cdxgen":
            if payload.target_type == "image":
                raise ValidationAppError("cdxgen does not support container image targets")
            result = generate_with_cdxgen(target=payload.target, project_type=payload.project_type)
        else:
            result = generate_sbom(
                tool="syft", target_type=payload.target_type, target=payload.target
            )
    except GenerationError as exc:
        raise ValidationAppError(str(exc), code="generation_failed") from exc

    try:
        sbom, _ = ingest_sbom(
            db,
            organisation_id=context.organisation_id,
            product=product,
            data=result.data,
            filename=f"generated-{result.tool}.json",
            actor_id=context.user.id,
            source=SBOMSource.GENERATED,
            tool=result.tool,
            tool_version=result.tool_version,
        )
    except SBOMValidationError as exc:
        raise ValidationAppError(
            f"Generated document could not be parsed: {exc}", code="generation_invalid_output"
        ) from exc

    generation = {
        "tool": result.tool,
        "tool_version": result.tool_version,
        "target": result.target,
        "target_type": result.target_type,
        "warnings": result.warnings,
    }
    sbom.metadata_extra = {**sbom.metadata_extra, "generation": generation}
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="sbom.generated",
        entity_type="sbom",
        entity_id=sbom.id,
        changes=generation,
    )
    db.commit()
    return GenerateSBOMResponse(
        sbom=_sbom_out(sbom), generation=generation, warnings=result.warnings
    )


@router.get("/{sbom_id}", response_model=SBOMDetail)
def get_sbom_detail(
    sbom_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.SBOM_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> SBOMDetail:
    sbom = get_sbom(db, context.organisation_id, sbom_id)
    dependencies = db.execute(
        select(ComponentDependency).where(ComponentDependency.sbom_id == sbom.id).limit(5000)
    ).scalars().all()
    return SBOMDetail(
        **SBOMOut.model_validate(sbom).model_dump(),
        dependencies=[
            DependencyOut(
                from_component_id=edge.from_component_id,
                to_component_id=edge.to_component_id,
                relationship_type=edge.relationship_type,
            )
            for edge in dependencies
        ],
    )


@router.get("/{sbom_id}/components", response_model=Page[ComponentOut])
def list_components(
    sbom_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.SBOM_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    q: Annotated[str | None, Query(max_length=200)] = None,
    ecosystem: Annotated[str | None, Query(max_length=60)] = None,
    direct_only: bool = False,
) -> Page[ComponentOut]:
    sbom = get_sbom(db, context.organisation_id, sbom_id)
    query = select(SBOMComponent).where(SBOMComponent.sbom_id == sbom.id)
    if q:
        pattern = f"%{q.strip().lower()}%"
        query = query.where(
            func.lower(SBOMComponent.name).like(pattern)
            | func.lower(func.coalesce(SBOMComponent.purl, "")).like(pattern)
        )
    if ecosystem:
        query = query.where(SBOMComponent.ecosystem == ecosystem)
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = db.execute(
        query.order_by(SBOMComponent.name).offset(params.offset).limit(params.page_size)
    ).scalars().all()
    items = []
    for row in rows:
        payload = serialise_component(row)
        if direct_only and not payload["is_direct"]:
            continue
        items.append(ComponentOut(**payload))
    return Page[ComponentOut](**paginate(items, total, params))


@router.get("/{sbom_id}/download")
def download_sbom(
    sbom_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.SBOM_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> FileResponse:
    sbom = get_sbom(db, context.organisation_id, sbom_id)
    if not sbom.storage_path:
        raise NotFoundError("This SBOM has no stored document")
    path = (settings.storage_dir / sbom.storage_path).resolve()
    if not str(path).startswith(str(settings.storage_dir.resolve())) or not path.exists():
        raise NotFoundError("Stored document is unavailable")
    filename = sbom.filename or f"sbom-{sbom.id}.json"
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="sbom.downloaded",
        entity_type="sbom",
        entity_id=sbom.id,
    )
    db.commit()
    return FileResponse(path, filename=filename, media_type="application/octet-stream")
