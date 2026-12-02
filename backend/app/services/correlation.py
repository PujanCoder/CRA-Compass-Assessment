"""Vulnerability correlation pipeline.

SBOM components -> source adapters -> normalisation -> deduplication ->
product association -> deterministic assessment -> notifications.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.models.compliance import Notification
from app.models.enums import EvidenceType, NotificationType, SecurityEventType, Severity
from app.models.product import Product, SBOM, SBOMComponent
from app.models.security import (
    ProductVulnerability,
    Vulnerability,
    VulnerabilitySourceRecord,
)
from app.services.assessment import upsert_auto_assessment
from app.services.audit import notify
from app.services.events import publish_event
from app.services.evidence import store_evidence
from app.services.remediation import create_task_for_finding
from app.services.vuln_sources import (
    NormalizedVulnerability,
    SourceStatus,
    apply_epss,
    apply_kev,
    component_is_affected,
    enrich_with_nvd,
    fetch_epss,
    fetch_kev,
    query_osv,
)
from app.services.versioning import severity_from_cvss

logger = get_logger(__name__)

NVD_ENRICHMENT_LIMIT = 25
EPSS_LOOKUP_LIMIT = 300


@dataclass(slots=True)
class SyncReport:
    components_scanned: int = 0
    vulnerabilities_found: int = 0
    new_vulnerabilities: int = 0
    associations: int = 0
    kev_matches: int = 0
    critical_findings: int = 0
    source_statuses: list[SourceStatus] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duration_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "components_scanned": self.components_scanned,
            "vulnerabilities_found": self.vulnerabilities_found,
            "new_vulnerabilities": self.new_vulnerabilities,
            "associations": self.associations,
            "kev_matches": self.kev_matches,
            "critical_findings": self.critical_findings,
            "duration_ms": self.duration_ms,
            "errors": self.errors,
            "sources": [
                {
                    "source": status.source,
                    "available": status.available,
                    "stale": status.stale,
                    "fetched_at": status.fetched_at.isoformat() if status.fetched_at else None,
                    "message": status.message,
                    "cached_entries": status.cached_entries,
                }
                for status in self.source_statuses
            ],
        }


def sync_sbom_vulnerabilities(
    db: Session,
    *,
    organisation_id: uuid.UUID,
    product: Product,
    sbom: SBOM,
    actor_id: uuid.UUID | None = None,
    query_nvd: bool = True,
) -> SyncReport:
    started = time.monotonic()
    report = SyncReport()
    components = db.execute(
        select(SBOMComponent).where(SBOMComponent.sbom_id == sbom.id)
    ).scalars().all()
    report.components_scanned = len(components)

    def mark_scanned() -> None:
        if any(status.available for status in report.source_statuses):
            sbom.scanned_at = datetime.now(UTC)
            db.flush()

    if not components:
        report.duration_ms = int((time.monotonic() - started) * 1000)
        return report

    component_payload = [
        {
            "identity_key": component.identity_key,
            "purl": component.purl,
            "name": component.name,
            "version": component.version,
            "ecosystem": component.ecosystem,
        }
        for component in components
    ]
    matches, osv_status = query_osv(db, component_payload)
    report.source_statuses.extend(osv_status)
    if osv_status and not osv_status[0].available:
        report.errors.append("OSV unavailable - results may rely on cached data")

    by_canonical: dict[str, NormalizedVulnerability] = {}
    per_component: dict[str, list[str]] = {}
    for component in components:
        canonical_ids: list[str] = []
        for normalized in matches.get(component.identity_key, []):
            canonical_ids.append(normalized.canonical_id)
            existing = by_canonical.get(normalized.canonical_id)
            by_canonical[normalized.canonical_id] = (
                merge_normalized(existing, normalized) if existing else normalized
            )
        per_component[component.identity_key] = canonical_ids

    report.vulnerabilities_found = len(by_canonical)
    if not by_canonical:
        _store_sync_evidence(db, organisation_id, product, sbom, report, actor_id)
        mark_scanned()
        report.duration_ms = int((time.monotonic() - started) * 1000)
        return report

    cve_ids = {nv.cve_id for nv in by_canonical.values() if nv.cve_id}
    kev_index, kev_status = fetch_kev(db)
    report.source_statuses.append(kev_status)
    for normalized in by_canonical.values():
        apply_kev(normalized, kev_index)

    epss_index, epss_status = fetch_epss(db, list(cve_ids)[:EPSS_LOOKUP_LIMIT])
    report.source_statuses.append(epss_status)
    for normalized in by_canonical.values():
        apply_epss(normalized, epss_index)

    if query_nvd:
        enriched = 0
        for normalized in by_canonical.values():
            if enriched >= NVD_ENRICHMENT_LIMIT:
                break
            if normalized.cve_id and (normalized.cvss_score is None or not normalized.summary):
                status = enrich_with_nvd(db, normalized)
                if status is not None:
                    report.source_statuses.append(status)
                    enriched += 1

    vulnerability_map: dict[str, Vulnerability] = {}
    for canonical_id, normalized in by_canonical.items():
        vulnerability, created = upsert_vulnerability(db, normalized)
        vulnerability_map[canonical_id] = vulnerability
        if created:
            report.new_vulnerabilities += 1
        if vulnerability.is_known_exploited:
            report.kev_matches += 1
        if vulnerability.severity is Severity.CRITICAL:
            report.critical_findings += 1

    for component in components:
        canonical_ids = per_component.get(component.identity_key, [])
        for canonical_id in canonical_ids:
            normalized = by_canonical[canonical_id]
            vulnerability = vulnerability_map[canonical_id]
            # OSV only returns records for the version we queried, so a returned
            # record counts as affected even when our local range parser cannot
            # interpret a GIT range.  The local evaluation only enriches the
            # matched-range description used as evidence.
            _, matched_range = component_is_affected(
                normalized,
                version=component.version,
                purl=component.purl,
                ecosystem=component.ecosystem,
                name=component.name,
            )
            association, is_new = _upsert_association(
                db,
                organisation_id=organisation_id,
                product=product,
                sbom=sbom,
                component=component,
                vulnerability=vulnerability,
                matched_range=matched_range,
            )
            report.associations += 1
            upsert_auto_assessment(
                db,
                organisation_id=organisation_id,
                product_vulnerability=association,
                vulnerability=vulnerability,
                component_present=True,
                installed_version=component.version,
                is_direct=bool(component.metadata_extra.get("is_direct", True)),
                fixed_version=association.fixed_version,
                actor_id=actor_id,
            )
            if is_new:
                publish_event(
                    db,
                    organisation_id=organisation_id,
                    event_type=SecurityEventType.KEV_MATCH
                    if vulnerability.is_known_exploited
                    else SecurityEventType.VULNERABILITY_DISCOVERED,
                    severity=vulnerability.severity,
                    title=f"{vulnerability.canonical_id} affects {product.name}",
                    message=f"Matched {component.name} {component.version or ''}".strip(),
                    payload={
                        "vulnerability_id": str(vulnerability.id),
                        "canonical_id": vulnerability.canonical_id,
                        "severity": vulnerability.severity.value,
                        "known_exploited": vulnerability.is_known_exploited,
                    },
                    product_id=product.id,
                    entity_type="vulnerability",
                    entity_id=vulnerability.id,
                )
                create_task_for_finding(
                    db,
                    product=product,
                    association=association,
                    vulnerability=vulnerability,
                    component=component,
                    actor_id=actor_id,
                )
            if vulnerability.is_known_exploited:
                _notify_once(
                    db,
                    organisation_id=organisation_id,
                    notification_type=NotificationType.KEV_MATCH,
                    severity=Severity.CRITICAL,
                    title=f"Known exploited vulnerability {vulnerability.canonical_id} affects {product.name}",
                    message=(
                        f"{vulnerability.canonical_id} is listed in the CISA KEV catalog and matches "
                        f"{component.name} {component.version} in product '{product.name}'."
                    ),
                    link=f"/vulnerabilities/{vulnerability.id}",
                )
            elif vulnerability.severity is Severity.CRITICAL:
                _notify_once(
                    db,
                    organisation_id=organisation_id,
                    notification_type=NotificationType.CRITICAL_FINDING,
                    severity=Severity.CRITICAL,
                    title=f"Critical finding {vulnerability.canonical_id} in {product.name}",
                    message=(
                        f"{vulnerability.canonical_id} (CVSS {vulnerability.cvss_score}) matches "
                        f"{component.name} {component.version}."
                    ),
                    link=f"/vulnerabilities/{vulnerability.id}",
                )

    _store_sync_evidence(db, organisation_id, product, sbom, report, actor_id)
    mark_scanned()
    report.duration_ms = int((time.monotonic() - started) * 1000)
    db.flush()
    return report


def merge_normalized(
    existing: NormalizedVulnerability, new: NormalizedVulnerability
) -> NormalizedVulnerability:
    merged = existing
    merged.summary = merged.summary or new.summary
    merged.details = merged.details or new.details
    if new.cvss_score is not None and (
        merged.cvss_score is None or new.cvss_score > merged.cvss_score
    ):
        merged.cvss_score = new.cvss_score
        merged.cvss_vector = new.cvss_vector or merged.cvss_vector
        merged.cvss_version = new.cvss_version or merged.cvss_version
        merged.severity = new.severity
    elif merged.severity == "unknown" and new.severity != "unknown":
        merged.severity = new.severity
    merged.cve_id = merged.cve_id or new.cve_id
    merged.ghsa_id = merged.ghsa_id or new.ghsa_id
    merged.osv_id = merged.osv_id or new.osv_id
    merged.published_at = merged.published_at or new.published_at
    merged.modified_at = merged.modified_at or new.modified_at
    merged.aliases = sorted(set(merged.aliases) | set(new.aliases))
    existing_urls = {ref.get("url") for ref in merged.references}
    merged.references.extend(ref for ref in new.references if ref.get("url") not in existing_urls)
    merged.affected_packages.extend(new.affected_packages)
    merged.fixed_versions = sorted(set(merged.fixed_versions) | set(new.fixed_versions))
    merged.data_sources = sorted(set(merged.data_sources) | set(new.data_sources))
    merged.raw_records.extend(new.raw_records)
    return merged


def upsert_vulnerability(
    db: Session, normalized: NormalizedVulnerability
) -> tuple[Vulnerability, bool]:
    vulnerability = db.execute(
        select(Vulnerability).where(Vulnerability.canonical_id == normalized.canonical_id)
    ).scalar_one_or_none()
    created = vulnerability is None
    try:
        severity = Severity(normalized.severity)
    except ValueError:
        severity = Severity(severity_from_cvss(normalized.cvss_score))

    if vulnerability is None:
        vulnerability = Vulnerability(
            canonical_id=normalized.canonical_id,
            cve_id=normalized.cve_id,
            ghsa_id=normalized.ghsa_id,
            osv_id=normalized.osv_id,
            summary=normalized.summary,
            details=normalized.details,
            severity=severity,
            cvss_score=normalized.cvss_score,
            cvss_vector=normalized.cvss_vector,
            cvss_version=normalized.cvss_version,
            published_at=normalized.published_at,
            modified_at=normalized.modified_at,
            primary_source=normalized.primary_source,
            aliases=normalized.aliases,
            references=normalized.references,
            is_known_exploited=normalized.is_known_exploited,
            kev_due_date=normalized.kev_due_date,
            kev_required_action=normalized.kev_required_action,
            epss_score=normalized.epss_score,
            epss_percentile=normalized.epss_percentile,
            epss_date=normalized.epss_date,
            affected_packages=normalized.affected_packages,
            fixed_versions=normalized.fixed_versions,
            data_sources=normalized.data_sources,
            last_synced_at=datetime.now(UTC),
        )
        db.add(vulnerability)
        db.flush()
    else:
        vulnerability.summary = normalized.summary or vulnerability.summary
        vulnerability.details = normalized.details or vulnerability.details
        if normalized.cvss_score is not None and (
            vulnerability.cvss_score is None or normalized.cvss_score >= vulnerability.cvss_score
        ):
            vulnerability.cvss_score = normalized.cvss_score
            vulnerability.cvss_vector = normalized.cvss_vector or vulnerability.cvss_vector
            vulnerability.cvss_version = normalized.cvss_version or vulnerability.cvss_version
            vulnerability.severity = severity
        elif vulnerability.severity is Severity.UNKNOWN:
            vulnerability.severity = severity
        vulnerability.cve_id = vulnerability.cve_id or normalized.cve_id
        vulnerability.ghsa_id = vulnerability.ghsa_id or normalized.ghsa_id
        vulnerability.osv_id = vulnerability.osv_id or normalized.osv_id
        vulnerability.aliases = sorted(set(vulnerability.aliases or []) | set(normalized.aliases))
        existing_urls = {ref.get("url") for ref in vulnerability.references or []}
        merged_refs = list(vulnerability.references or [])
        merged_refs.extend(ref for ref in normalized.references if ref.get("url") not in existing_urls)
        vulnerability.references = merged_refs
        vulnerability.is_known_exploited = (
            vulnerability.is_known_exploited or normalized.is_known_exploited
        )
        vulnerability.kev_due_date = normalized.kev_due_date or vulnerability.kev_due_date
        vulnerability.kev_required_action = (
            normalized.kev_required_action or vulnerability.kev_required_action
        )
        vulnerability.epss_score = normalized.epss_score or vulnerability.epss_score
        vulnerability.epss_percentile = (
            normalized.epss_percentile or vulnerability.epss_percentile
        )
        vulnerability.epss_date = normalized.epss_date or vulnerability.epss_date
        if normalized.affected_packages:
            vulnerability.affected_packages = normalized.affected_packages
        vulnerability.fixed_versions = sorted(
            set(vulnerability.fixed_versions or []) | set(normalized.fixed_versions)
        )
        vulnerability.data_sources = sorted(
            set(vulnerability.data_sources or []) | set(normalized.data_sources)
        )
        vulnerability.last_synced_at = datetime.now(UTC)
        db.flush()

    for source, source_id, raw in normalized.raw_records:
        existing_record = db.execute(
            select(VulnerabilitySourceRecord).where(
                VulnerabilitySourceRecord.source == source,
                VulnerabilitySourceRecord.source_id == source_id,
            )
        ).scalar_one_or_none()
        payload_hash = hashlib.sha256(
            json.dumps(raw, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        if existing_record is None:
            db.add(
                VulnerabilitySourceRecord(
                    vulnerability_id=vulnerability.id,
                    source=source,
                    source_id=source_id[:120],
                    raw=raw if isinstance(raw, dict) else {"value": raw},
                    payload_hash=payload_hash,
                    fetched_at=datetime.now(UTC),
                )
            )
        else:
            existing_record.vulnerability_id = vulnerability.id
            existing_record.raw = raw if isinstance(raw, dict) else {"value": raw}
            existing_record.payload_hash = payload_hash
            existing_record.fetched_at = datetime.now(UTC)
    db.flush()
    return vulnerability, created


def _upsert_association(
    db: Session,
    *,
    organisation_id: uuid.UUID,
    product: Product,
    sbom: SBOM,
    component: SBOMComponent,
    vulnerability: Vulnerability,
    matched_range: str | None,
) -> tuple[ProductVulnerability, bool]:
    association = db.execute(
        select(ProductVulnerability).where(
            ProductVulnerability.component_id == component.id,
            ProductVulnerability.vulnerability_id == vulnerability.id,
        )
    ).scalar_one_or_none()
    fixed = _best_fixed_version(vulnerability, component.version)
    now = datetime.now(UTC)
    created = association is None
    if association is None:
        association = ProductVulnerability(
            organisation_id=organisation_id,
            product_id=product.id,
            sbom_id=sbom.id,
            component_id=component.id,
            vulnerability_id=vulnerability.id,
            matched_range=matched_range,
            installed_version=component.version,
            fixed_version=fixed,
            status="open",
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(association)
        db.flush()
    else:
        association.last_seen_at = now
        association.installed_version = component.version
        association.matched_range = matched_range or association.matched_range
        association.fixed_version = fixed or association.fixed_version
        association.sbom_id = sbom.id
        db.flush()
    return association, created


def _best_fixed_version(vulnerability: Vulnerability, installed: str | None) -> str | None:
    from app.services.versioning import IncomparableVersion, compare_versions

    candidates = vulnerability.fixed_versions or []
    if not candidates:
        return None
    if not installed:
        return candidates[0]
    best: str | None = None
    for candidate in candidates:
        try:
            if compare_versions(candidate, installed, "generic") > 0:
                if best is None or compare_versions(candidate, best, "generic") < 0:
                    best = candidate
        except IncomparableVersion:
            continue
    return best or candidates[0]


def _notify_once(
    db: Session,
    *,
    organisation_id: uuid.UUID,
    notification_type: NotificationType,
    severity: Severity,
    title: str,
    message: str,
    link: str,
) -> None:
    existing = db.execute(
        select(Notification).where(
            Notification.organisation_id == organisation_id,
            Notification.title == title[:300],
        )
    ).scalars().first()
    if existing is not None:
        return
    notify(
        db,
        organisation_id=organisation_id,
        notification_type=notification_type,
        severity=severity,
        title=title,
        message=message,
        link=link,
    )


def _store_sync_evidence(
    db: Session,
    organisation_id: uuid.UUID,
    product: Product,
    sbom: SBOM,
    report: SyncReport,
    actor_id: uuid.UUID | None,
) -> None:
    payload = {
        "sbom_id": str(sbom.id),
        "sbom_sha256": sbom.sha256,
        "generated_at": datetime.now(UTC).isoformat(),
        "report": report.as_dict(),
    }
    store_evidence(
        db,
        organisation_id=organisation_id,
        evidence_type=EvidenceType.VULNERABILITY_DB,
        title=f"Vulnerability correlation run for {product.name} ({sbom.filename or sbom.sha256[:12]})",
        source="osv+nvd+kev+epss",
        content=json.dumps(payload, indent=2, default=str),
        product_id=product.id,
        collection_method="automated-correlation",
        content_type="application/json",
        created_by_id=actor_id,
        metadata_extra={"sbom_id": str(sbom.id), "ruleset": "correlation-v1"},
        persist_file=False,
    )
