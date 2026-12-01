"""Demo mode: explicitly labelled sample content.

Demo mode never fabricates vulnerability intelligence.  It creates a product
and a real CycloneDX document built from public package coordinates; the user
then runs a normal vulnerability sync, which fetches real records from the
public sources (or cached copies when offline).
"""

from __future__ import annotations

import json
from typing import Annotated

from fastapi import APIRouter, Depends, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, Permission, require_permission
from app.db.session import get_db
from app.models.enums import SBOMSource
from app.models.product import Product
from app.schemas.api import SBOMOut
from app.services.audit import record_audit
from app.services.sbom_ingest import ingest_sbom

router = APIRouter(prefix="/demo", tags=["demo"])

DEMO_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": "urn:uuid:6f0c4d2e-demo-4a2b-9f0c-cracompassdemo",
    "version": 1,
    "metadata": {
        "timestamp": "2024-06-01T00:00:00Z",
        "tools": {"components": [{"type": "application", "name": "CRA Compass demo", "version": "1.0"}]},
        "component": {"type": "application", "bom-ref": "root", "name": "Demo Payment Gateway", "version": "1.0.0"},
    },
    "components": [
        {
            "type": "library",
            "bom-ref": "pkg:pypi/django@3.2.0",
            "name": "django",
            "version": "3.2.0",
            "purl": "pkg:pypi/django@3.2.0",
            "supplier": {"name": "Django Software Foundation"},
            "licenses": [{"license": {"id": "BSD-3-Clause"}}],
        },
        {
            "type": "library",
            "bom-ref": "pkg:npm/lodash@4.17.20",
            "name": "lodash",
            "version": "4.17.20",
            "purl": "pkg:npm/lodash@4.17.20",
            "licenses": [{"license": {"id": "MIT"}}],
        },
        {
            "type": "library",
            "bom-ref": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            "name": "log4j-core",
            "version": "2.14.1",
            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            "supplier": {"name": "Apache Software Foundation"},
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        },
        {
            "type": "library",
            "bom-ref": "pkg:pypi/requests@2.31.0",
            "name": "requests",
            "version": "2.31.0",
            "purl": "pkg:pypi/requests@2.31.0",
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        },
    ],
    "dependencies": [
        {"ref": "root", "dependsOn": ["pkg:pypi/django@3.2.0", "pkg:npm/lodash@4.17.20"]},
        {"ref": "pkg:pypi/django@3.2.0", "dependsOn": ["pkg:pypi/requests@2.31.0"]},
    ],
}


@router.get("/status")
def demo_status(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict:
    demo_products = db.execute(
        select(Product).where(
            Product.organisation_id == context.organisation_id,
            Product.name.like("Demo %"),
        )
    ).scalars().all()
    return {
        "demo_mode": True,
        "demo_products": [{"id": str(product.id), "name": product.name} for product in demo_products],
        "note": (
            "Demo content is explicitly labelled. Vulnerability data is only ever fetched from "
            "the public sources, never invented."
        ),
    }


@router.post("/seed", response_model=SBOMOut, status_code=status.HTTP_201_CREATED)
def seed_demo(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> SBOMOut:
    product = db.execute(
        select(Product).where(
            Product.organisation_id == context.organisation_id,
            Product.name == "Demo Payment Gateway",
        )
    ).scalar_one_or_none()
    if product is None:
        product = Product(
            organisation_id=context.organisation_id,
            name="Demo Payment Gateway",
            description=(
                "[DEMO CONTENT] Sample product created by demo mode. Delete it once you have "
                "added your own products."
            ),
            manufacturer="Demo Manufacturing GmbH",
            version="1.0.0",
            category="payment gateway",
            deployment_model="cloud",
            operating_systems=["linux"],
            owner_id=context.user.id,
        )
        db.add(product)
        db.flush()

    data = json.dumps(DEMO_SBOM).encode("utf-8")
    sbom, _ = ingest_sbom(
        db,
        organisation_id=context.organisation_id,
        product=product,
        data=data,
        filename="demo-cyclonedx.json",
        actor_id=context.user.id,
        source=SBOMSource.UPLOAD,
    )
    sbom.metadata_extra = {**sbom.metadata_extra, "demo": True}
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="demo.seeded",
        entity_type="sbom",
        entity_id=sbom.id,
        changes={"product": product.name, "components": sbom.component_count},
    )
    db.commit()
    return SBOMOut.model_validate(sbom)
