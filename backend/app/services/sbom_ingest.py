"""SBOM ingestion: persist parsed documents, components and dependency edges."""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.enums import EvidenceType, SBOMSource, SBOMStatus
from app.models.product import ComponentDependency, Product, SBOM, SBOMComponent
from app.services.evidence import store_evidence
from app.services.sbom_parser import ParsedSBOM, SBOMValidationError, parse_sbom

SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_filename(filename: str | None) -> str | None:
    """Reduce an untrusted filename to a flat, traversal-free label."""
    if not filename:
        return None
    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
    base = SAFE_NAME.sub("_", base)
    while ".." in base:
        base = base.replace("..", "_")
    base = base.strip("._") or "sbom"
    return base[:200]


def _store_file(organisation_id: uuid.UUID, data: bytes, filename: str | None) -> str:
    directory = settings.storage_dir / "sboms" / str(organisation_id)
    directory.mkdir(parents=True, exist_ok=True)
    suffix = ".json"
    if filename and "." in filename:
        candidate = "." + filename.rsplit(".", 1)[1].lower()
        if candidate in {".json", ".xml", ".spdx", ".txt", ".cdx", ".bom"}:
            suffix = candidate
    target = directory / f"{uuid.uuid4()}{suffix}"
    target.write_bytes(data)
    return str(target.relative_to(settings.storage_dir))


def ingest_sbom(
    db: Session,
    *,
    organisation_id: uuid.UUID,
    product: Product,
    data: bytes,
    filename: str | None,
    actor_id: uuid.UUID | None = None,
    source: SBOMSource = SBOMSource.UPLOAD,
    tool: str | None = None,
    tool_version: str | None = None,
    product_version_id: uuid.UUID | None = None,
    store_evidence_record: bool = True,
) -> tuple[SBOM, ParsedSBOM]:
    parsed = parse_sbom(data, filename)
    digest = hashlib.sha256(data).hexdigest()
    stored_path = _store_file(organisation_id, data, filename)

    duplicate = db.execute(
        select(SBOM).where(SBOM.product_id == product.id, SBOM.sha256 == digest)
    ).scalars().first()

    sbom = SBOM(
        organisation_id=organisation_id,
        product_id=product.id,
        product_version_id=product_version_id,
        format=parsed.format,
        spec_version=parsed.spec_version,
        serial_number=(parsed.serial_number or "")[:255] or None,
        filename=_safe_filename(filename),
        storage_path=stored_path,
        sha256=digest,
        size_bytes=len(data),
        status=SBOMStatus.PARSED,
        source=source,
        tool=tool or parsed.tool,
        tool_version=tool_version or parsed.tool_version,
        component_count=len(parsed.components),
        raw_document=parsed.raw_document,
        metadata_extra={
            **parsed.metadata,
            "warnings": parsed.warnings,
            "duplicate_of": str(duplicate.id) if duplicate else None,
            "dependency_edges": len(parsed.dependencies),
            "direct_components": sum(1 for c in parsed.components if c.is_direct),
        },
        created_by_id=actor_id,
        parsed_at=datetime.now(UTC),
    )
    db.add(sbom)
    db.flush()

    ref_map: dict[str, SBOMComponent] = {}
    identity_seen: dict[str, SBOMComponent] = {}
    for parsed_component in parsed.components:
        existing = identity_seen.get(parsed_component.identity_key)
        if existing is not None:
            existing.licenses = sorted(set(existing.licenses) | set(parsed_component.licenses))
            if parsed_component.bom_ref:
                ref_map[parsed_component.bom_ref] = existing
            continue
        component = SBOMComponent(
            sbom_id=sbom.id,
            organisation_id=organisation_id,
            bom_ref=parsed_component.bom_ref,
            identity_key=parsed_component.identity_key,
            name=parsed_component.name,
            version=parsed_component.version,
            purl=parsed_component.purl,
            ecosystem=parsed_component.ecosystem,
            supplier=parsed_component.supplier,
            licenses=parsed_component.licenses,
            hashes=parsed_component.hashes,
            component_type=parsed_component.component_type,
            scope=parsed_component.scope,
            metadata_extra={"is_direct": parsed_component.is_direct},
        )
        db.add(component)
        identity_seen[parsed_component.identity_key] = component
        if parsed_component.bom_ref:
            ref_map[parsed_component.bom_ref] = component
    db.flush()

    edge_count = 0
    for from_ref, to_ref, relationship_type in parsed.dependencies:
        if not to_ref:
            continue
        target = ref_map.get(to_ref)
        if target is None:
            continue
        source_component = ref_map.get(from_ref) if from_ref else None
        edge = ComponentDependency(
            sbom_id=sbom.id,
            organisation_id=organisation_id,
            from_component_id=source_component.id if source_component else None,
            to_component_id=target.id,
            relationship_type=relationship_type[:40],
        )
        db.add(edge)
        edge_count += 1
    sbom.metadata_extra = {**sbom.metadata_extra, "dependency_edges_stored": edge_count}
    db.flush()

    if store_evidence_record:
        store_evidence(
            db,
            organisation_id=organisation_id,
            evidence_type=EvidenceType.SBOM,
            title=f"SBOM {parsed.format.value} for {product.name} ({len(parsed.components)} components)",
            source=source.value,
            content=data,
            product_id=product.id,
            collection_method=f"sbom-{source.value}",
            content_type="application/json" if "json" in parsed.format.value else "application/xml",
            created_by_id=actor_id,
            object_path=stored_path,
            metadata_extra={
                "sbom_id": str(sbom.id),
                "format": parsed.format.value,
                "spec_version": parsed.spec_version,
                "components": len(parsed.components),
            },
        )
    return sbom, parsed


def sbom_summary(sbom: SBOM) -> dict:
    return {
        "id": str(sbom.id),
        "format": sbom.format.value,
        "spec_version": sbom.spec_version,
        "component_count": sbom.component_count,
        "status": sbom.status.value,
        "sha256": sbom.sha256,
        "size_bytes": sbom.size_bytes,
        "created_at": sbom.created_at.isoformat() if sbom.created_at else None,
    }


def serialise_component(component: SBOMComponent) -> dict:
    return {
        "id": str(component.id),
        "name": component.name,
        "version": component.version,
        "purl": component.purl,
        "ecosystem": component.ecosystem,
        "supplier": component.supplier,
        "licenses": component.licenses,
        "hashes": component.hashes,
        "component_type": component.component_type,
        "scope": component.scope,
        "is_direct": bool((component.metadata_extra or {}).get("is_direct", True)),
    }


def parse_error_message(exc: SBOMValidationError) -> str:
    return str(exc)
