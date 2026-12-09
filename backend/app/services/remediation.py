"""Remediation tasks: creation from findings, and verification after a rescan.

A task is created only for findings that warrant tracked work (KEV, critical, or
high with a published fix).  Verification compares the installed component
version in the newest SBOM against the advisory's fixed version using the
ecosystem-aware comparator; it never trusts a free-text note alone.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.models.enums import (
    RemediationAction,
    RemediationStatus,
    SecurityEventType,
    Severity,
)
from app.models.intelligence import RemediationTask
from app.models.product import Product, SBOM, SBOMComponent
from app.models.security import ProductVulnerability, Vulnerability
from app.services.events import publish_event
from app.services.versioning import compare_versions

logger = get_logger(__name__)

TASKABLE_SEVERITIES = {Severity.CRITICAL, Severity.HIGH}


def should_track(vulnerability: Vulnerability, fixed_version: str | None) -> bool:
    if vulnerability.is_known_exploited:
        return True
    if vulnerability.severity in TASKABLE_SEVERITIES:
        return True
    return bool(fixed_version) and vulnerability.severity is Severity.MEDIUM


def build_guidance(
    vulnerability: Vulnerability, component_name: str, installed: str | None, fixed: str | None
) -> str:
    parts = [
        f"{vulnerability.canonical_id} affects {component_name}"
        + (f" {installed}" if installed else "")
        + ".",
    ]
    if fixed:
        parts.append(f"Upgrade to {fixed} or later; the advisory lists that version as fixed.")
    else:
        parts.append(
            "No fixed version is published. Apply vendor mitigations and monitor the advisory."
        )
    if vulnerability.is_known_exploited:
        parts.append(
            "The vulnerability is listed in CISA KEV"
            + (f"; required action: {vulnerability.kev_required_action}." if vulnerability.kev_required_action else ".")
        )
    if vulnerability.summary:
        parts.append(f"Summary: {vulnerability.summary}")
    return " ".join(parts)


def advisory_url(vulnerability: Vulnerability) -> str | None:
    for reference in vulnerability.references or []:
        url = reference.get("url")
        if url:
            return url
    return None


def create_task_for_finding(
    db: Session,
    *,
    product: Product,
    association: ProductVulnerability,
    vulnerability: Vulnerability,
    component: SBOMComponent | None,
    actor_id: uuid.UUID | None = None,
) -> RemediationTask | None:
    fixed = association.fixed_version or (
        vulnerability.fixed_versions[0] if vulnerability.fixed_versions else None
    )
    if not should_track(vulnerability, fixed):
        return None

    dedupe_key = f"{product.id}:{vulnerability.id}:{component.id if component else 'none'}"
    existing = db.execute(
        select(RemediationTask).where(RemediationTask.dedupe_key == dedupe_key)
    ).scalar_one_or_none()
    if existing is not None:
        return existing

    task = RemediationTask(
        organisation_id=product.organisation_id,
        product_id=product.id,
        vulnerability_id=vulnerability.id,
        component_id=component.id if component else None,
        product_vulnerability_id=association.id,
        dedupe_key=dedupe_key,
        title=f"{vulnerability.canonical_id} in {component.name if component else 'component'}"
        f"{' ' + component.version if component and component.version else ''}",
        guidance=build_guidance(
            vulnerability,
            component.name if component else "component",
            component.version if component else None,
            fixed,
        ),
        action=RemediationAction.UPGRADE if fixed else RemediationAction.MITIGATE,
        status=RemediationStatus.OPEN,
        priority=vulnerability.severity,
        recommended_version=fixed,
        installed_version=component.version if component else None,
        source_url=advisory_url(vulnerability),
        created_by_id=actor_id,
    )
    db.add(task)
    db.flush()
    publish_event(
        db,
        organisation_id=product.organisation_id,
        event_type=SecurityEventType.REMEDIATION_CREATED,
        severity=vulnerability.severity,
        title=f"Remediation task created for {vulnerability.canonical_id}",
        message=task.title,
        payload={
            "task_id": str(task.id),
            "product_id": str(product.id),
            "recommended_version": fixed,
            "priority": vulnerability.severity.value,
        },
        product_id=product.id,
        entity_type="remediation_task",
        entity_id=task.id,
    )
    return task


def _latest_component(
    db: Session, product: Product, task: RemediationTask
) -> SBOMComponent | None:
    sbom = db.execute(
        select(SBOM)
        .where(SBOM.organisation_id == product.organisation_id, SBOM.product_id == product.id)
        .order_by(SBOM.created_at.desc())
    ).scalars().first()
    if sbom is None:
        return None
    query = select(SBOMComponent).where(SBOMComponent.sbom_id == sbom.id)
    if task.component_id is not None:
        original = db.get(SBOMComponent, task.component_id)
        if original is not None:
            query = query.where(SBOMComponent.name == original.name)
            if original.purl:
                # PURLs carry the version, so match on the base only.
                base = original.purl.split("@")[0]
                query = query.where(
                    or_(
                        SBOMComponent.purl == original.purl,
                        SBOMComponent.purl.startswith(f"{base}@"),
                        SBOMComponent.purl == base,
                    )
                )
    return db.execute(query).scalars().first()


def verify_task(db: Session, task: RemediationTask) -> dict[str, Any]:
    """Re-check the newest SBOM and record the outcome.  Never guesses."""
    product = db.get(Product, task.product_id)
    vulnerability = db.get(Vulnerability, task.vulnerability_id)
    if product is None or vulnerability is None:
        return {"resolved": False, "reason": "product or vulnerability no longer exists"}

    component = _latest_component(db, product, task)
    now = datetime.now(UTC)
    task.verified_at = now

    if component is None:
        task.status = RemediationStatus.VERIFIED
        task.resolved_at = task.resolved_at or now
        task.verification_note = (
            "The affected component is no longer present in the newest SBOM; the finding is "
            "considered resolved by removal."
        )
        return {"resolved": True, "reason": "component_removed", "component": None}

    fixed = task.recommended_version or (
        vulnerability.fixed_versions[0] if vulnerability.fixed_versions else None
    )
    installed = component.version
    if fixed and installed:
        try:
            comparison = compare_versions(installed, fixed, component.ecosystem or "generic")
        except Exception:  # noqa: BLE001 - unparseable versions are not evidence
            comparison = None
        if comparison is not None and comparison >= 0:
            task.status = RemediationStatus.VERIFIED
            task.resolved_at = task.resolved_at or now
            task.verification_note = (
                f"Newest SBOM has {component.name} {installed}, which is at or above the fixed "
                f"version {fixed}."
            )
            return {"resolved": True, "reason": "version_fixed", "installed": installed, "fixed": fixed}

    if fixed is None:
        task.verification_note = (
            "No fixed version is published, so automatic verification cannot confirm a fix. "
            "An analyst must record the mitigation applied."
        )
    else:
        task.verification_note = (
            f"Newest SBOM still has {component.name} {installed or 'unknown'}; the fixed version is "
            f"{fixed}. The finding is not resolved."
        )
    if task.status in {RemediationStatus.RESOLVED, RemediationStatus.VERIFIED}:
        task.status = RemediationStatus.IN_PROGRESS
    return {
        "resolved": False,
        "reason": "still_affected",
        "installed": installed,
        "fixed": fixed,
    }
