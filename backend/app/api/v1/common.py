"""Shared tenant-scoped lookups.

Every helper takes ``organisation_id`` from the authenticated context, so a
resource that belongs to another organisation is indistinguishable from one
that does not exist.
"""

from __future__ import annotations

import uuid
from typing import TypeVar

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import NotFoundError
from app.models.compliance import SecurityIncident
from app.models.product import Product, SBOM
from app.models.security import Evidence, ExploitabilityAssessment, VEXStatement, Vulnerability

T = TypeVar("T")


def get_product(db: Session, organisation_id: uuid.UUID, product_id: uuid.UUID) -> Product:
    product = db.execute(
        select(Product).where(Product.id == product_id, Product.organisation_id == organisation_id)
    ).scalar_one_or_none()
    if product is None:
        raise NotFoundError("Product not found")
    return product


def get_sbom(db: Session, organisation_id: uuid.UUID, sbom_id: uuid.UUID) -> SBOM:
    sbom = db.execute(
        select(SBOM).where(SBOM.id == sbom_id, SBOM.organisation_id == organisation_id)
    ).scalar_one_or_none()
    if sbom is None:
        raise NotFoundError("SBOM not found")
    return sbom


def get_vulnerability(db: Session, vulnerability_id: uuid.UUID) -> Vulnerability:
    """Vulnerabilities are global reference data, not tenant-owned."""
    vulnerability = db.get(Vulnerability, vulnerability_id)
    if vulnerability is None:
        raise NotFoundError("Vulnerability not found")
    return vulnerability


def get_assessment(
    db: Session, organisation_id: uuid.UUID, assessment_id: uuid.UUID
) -> ExploitabilityAssessment:
    assessment = db.execute(
        select(ExploitabilityAssessment).where(
            ExploitabilityAssessment.id == assessment_id,
            ExploitabilityAssessment.organisation_id == organisation_id,
        )
    ).scalar_one_or_none()
    if assessment is None:
        raise NotFoundError("Assessment not found")
    return assessment


def get_vex(db: Session, organisation_id: uuid.UUID, vex_id: uuid.UUID) -> VEXStatement:
    statement = db.execute(
        select(VEXStatement).where(
            VEXStatement.id == vex_id, VEXStatement.organisation_id == organisation_id
        )
    ).scalar_one_or_none()
    if statement is None:
        raise NotFoundError("VEX statement not found")
    return statement


def get_evidence(db: Session, organisation_id: uuid.UUID, evidence_id: uuid.UUID) -> Evidence:
    evidence = db.execute(
        select(Evidence).where(
            Evidence.id == evidence_id, Evidence.organisation_id == organisation_id
        )
    ).scalar_one_or_none()
    if evidence is None:
        raise NotFoundError("Evidence not found")
    return evidence


def get_incident(
    db: Session, organisation_id: uuid.UUID, incident_id: uuid.UUID
) -> SecurityIncident:
    incident = db.execute(
        select(SecurityIncident).where(
            SecurityIncident.id == incident_id,
            SecurityIncident.organisation_id == organisation_id,
        )
    ).scalar_one_or_none()
    if incident is None:
        raise NotFoundError("Incident not found")
    return incident
