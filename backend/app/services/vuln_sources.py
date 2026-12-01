"""Adapters for public vulnerability intelligence sources.

Supported without any credential:

* OSV          - https://api.osv.dev (package/version query, purl aware)
* NVD          - https://services.nvd.nist.gov (CVE enrichment / CVSS)
* CISA KEV     - public JSON catalog of known exploited vulnerabilities
* FIRST EPSS   - public exploit prediction scores

Every adapter degrades gracefully: when a source is unreachable the caller
receives cached data marked ``stale`` or an explicit source-unavailable
status.  No vulnerability data is ever invented.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import get_logger
from app.models.compliance import SourceSyncState
from app.services.cvss import base_score
from app.services.http_client import http_client
from app.services.versioning import (
    fixed_versions_from_ranges,
    is_version_affected,
    severity_from_cvss,
)

logger = get_logger(__name__)

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


@dataclass(slots=True)
class SourceStatus:
    source: str
    available: bool
    stale: bool
    fetched_at: datetime | None
    message: str | None = None
    cached_entries: int = 0


@dataclass(slots=True)
class NormalizedVulnerability:
    canonical_id: str
    cve_id: str | None = None
    ghsa_id: str | None = None
    osv_id: str | None = None
    summary: str | None = None
    details: str | None = None
    severity: str = "unknown"
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None
    published_at: datetime | None = None
    modified_at: datetime | None = None
    primary_source: str | None = None
    aliases: list[str] = field(default_factory=list)
    references: list[dict[str, Any]] = field(default_factory=list)
    affected_packages: list[dict[str, Any]] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    is_known_exploited: bool = False
    kev_due_date: date | None = None
    kev_required_action: str | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_date: date | None = None
    data_sources: list[str] = field(default_factory=list)
    raw_records: list[tuple[str, str, dict[str, Any]]] = field(default_factory=list)


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    text = str(value).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except ValueError:
        return None


def _parse_date(value: Any) -> date | None:
    if not value:
        return None
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value)[:10]).date()
    except ValueError:
        return None


def record_source_sync(
    db: Session, source: str, *, ok: bool, error: str | None = None, count: int = 0
) -> None:
    state = db.execute(
        select(SourceSyncState).where(SourceSyncState.source == source)
    ).scalar_one_or_none()
    now = datetime.now(UTC)
    if state is None:
        state = SourceSyncState(source=source)
        db.add(state)
    state.last_attempt_at = now
    if ok:
        state.last_success_at = now
        state.last_status = "ok"
        state.last_error = None
        state.record_count = count
    else:
        state.last_status = "unavailable"
        state.last_error = (error or "unknown error")[:2000]
    db.flush()


def source_health(db: Session) -> list[SourceStatus]:
    states = {
        state.source: state for state in db.execute(select(SourceSyncState)).scalars().all()
    }
    statuses: list[SourceStatus] = []
    for source in ("osv", "nvd", "kev", "epss"):
        state = states.get(source)
        statuses.append(
            SourceStatus(
                source=source,
                available=bool(state and state.last_status == "ok"),
                stale=bool(
                    not state
                    or not state.last_success_at
                    or (datetime.now(UTC) - _aware(state.last_success_at)).total_seconds() > 86400
                ),
                fetched_at=_aware(state.last_success_at) if state and state.last_success_at else None,
                message=state.last_error if state else "never synchronised",
                cached_entries=state.record_count if state else 0,
            )
        )
    return statuses


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


# --------------------------------------------------------------------------
# OSV
# --------------------------------------------------------------------------
def query_osv(
    db: Session,
    components: Iterable[dict[str, Any]],
    *,
    max_components: int = 500,
) -> tuple[dict[str, list[NormalizedVulnerability]], list[SourceStatus]]:
    """Query OSV for each component.  Returns matches keyed by component identity."""
    results: dict[str, list[NormalizedVulnerability]] = {}
    statuses: list[SourceStatus] = []
    available = True
    stale = False
    fetched: datetime | None = None
    message: str | None = None

    for index, component in enumerate(components):
        if index >= max_components:
            break
        identity = component.get("identity_key") or component.get("purl") or component.get("name")
        if not identity:
            continue
        identity = str(identity)
        purl = component.get("purl")
        version = component.get("version")
        if not purl and not (component.get("name") and component.get("ecosystem")):
            results[identity] = []
            continue
        query: dict[str, Any] = {}
        if purl:
            # OSV rejects a query that carries a version both inside the purl and
            # in the dedicated version field, so the purl is stripped of it.
            query["package"] = {"purl": _purl_without_version(purl)}
        else:
            query["package"] = {
                "name": component["name"],
                "ecosystem": _osv_ecosystem(component.get("ecosystem")),
            }
        if version:
            query["version"] = version
        try:
            response = http_client.request(
                db,
                source="osv",
                cache_key=f"{purl or component['name']}@{version or '*'}",
                method="POST",
                url=f"{settings.osv_api_url.rstrip('/')}/query",
                json_body=query,
            )
            available = available and response.source_available
            stale = stale or response.stale
            fetched = fetched or response.fetched_at
            payload = response.payload or {}
            results[identity] = [
                _normalise_osv(vuln) for vuln in payload.get("vulns", []) if isinstance(vuln, dict)
            ]
        except Exception as exc:  # noqa: BLE001 - a source failure must not break the run
            available = False
            message = str(exc)[:300]
            logger.warning("osv_query_failed", extra={"extra_data": {"error": message}})
            results[identity] = []

    record_source_sync(db, "osv", ok=available, error=message, count=len(results))
    statuses.append(
        SourceStatus("osv", available, stale, fetched, message, len(results))
    )
    return results, statuses


def _purl_without_version(purl: str) -> str:
    from packageurl import PackageURL

    try:
        parsed = PackageURL.from_string(purl)
        return PackageURL(
            type=parsed.type,
            namespace=parsed.namespace,
            name=parsed.name,
            qualifiers=parsed.qualifiers,
        ).to_string()
    except ValueError:
        return purl.split("@")[0]


def _osv_ecosystem(ecosystem: str | None) -> str:
    mapping = {
        "pypi": "PyPI",
        "npm": "npm",
        "maven": "Maven",
        "golang": "Go",
        "cargo": "crates.io",
        "composer": "Packagist",
        "nuget": "NuGet",
        "gem": "RubyGems",
        "deb": "Debian",
        "apk": "Alpine",
    }
    return mapping.get((ecosystem or "").lower(), "Linux")


def _normalise_osv(vuln: dict[str, Any]) -> NormalizedVulnerability:
    vuln_id = str(vuln.get("id") or "")
    aliases = [str(a) for a in vuln.get("aliases") or [] if a]
    cve_id = next((a for a in aliases if CVE_RE.match(a)), None)
    if CVE_RE.match(vuln_id):
        cve_id = vuln_id
    ghsa_id = next((a for a in aliases if a.startswith("GHSA-")), None)
    if vuln_id.startswith("GHSA-"):
        ghsa_id = vuln_id

    cvss_score = None
    cvss_vector = None
    cvss_version = None
    for entry in vuln.get("severity") or []:
        if isinstance(entry, dict) and entry.get("score"):
            vector = str(entry["score"])
            if vector.startswith("CVSS:"):
                cvss_vector = vector
                cvss_version = vector.split("/", 1)[0].replace("CVSS:", "")
                cvss_score = base_score(vector)
                break
    database_specific = vuln.get("database_specific") or {}
    severity_label = str(database_specific.get("severity") or "").lower()
    if cvss_score is not None:
        severity = severity_from_cvss(cvss_score)
    elif severity_label:
        severity = severity_label if severity_label != "moderate" else "medium"
    else:
        severity = "unknown"

    affected_packages: list[dict[str, Any]] = []
    fixed: list[str] = []
    for affected in vuln.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        package = affected.get("package") or {}
        ranges = affected.get("ranges") or []
        affected_packages.append(
            {
                "ecosystem": package.get("ecosystem"),
                "name": package.get("name"),
                "purl": package.get("purl"),
                "ranges": ranges,
                "versions": affected.get("versions") or [],
            }
        )
        for version in fixed_versions_from_ranges(ranges):
            if version not in fixed:
                fixed.append(version)

    references = [
        {"type": ref.get("type"), "url": ref.get("url")}
        for ref in vuln.get("references") or []
        if isinstance(ref, dict) and ref.get("url")
    ]
    return NormalizedVulnerability(
        canonical_id=cve_id or vuln_id,
        cve_id=cve_id,
        ghsa_id=ghsa_id,
        osv_id=vuln_id or None,
        summary=(vuln.get("summary") or "")[:500] or None,
        details=vuln.get("details"),
        severity=severity,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        cvss_version=cvss_version,
        published_at=_parse_dt(vuln.get("published")),
        modified_at=_parse_dt(vuln.get("modified")),
        primary_source="osv",
        aliases=sorted({vuln_id, *aliases} - {""}),
        references=references,
        affected_packages=affected_packages,
        fixed_versions=fixed,
        data_sources=["osv"],
        raw_records=[("osv", vuln_id or "unknown", vuln)],
    )


def purl_base_key(purl: str | None) -> str:
    """Version-independent identity of a purl (type/namespace/name)."""
    if not purl:
        return ""
    from packageurl import PackageURL

    try:
        parsed = PackageURL.from_string(purl)
    except ValueError:
        return purl.split("?", 1)[0].rsplit("@", 1)[0].lower()
    return f"{parsed.type}/{parsed.namespace or ''}/{parsed.name}".lower()


def component_is_affected(
    vulnerability: NormalizedVulnerability,
    *,
    version: str | None,
    purl: str | None,
    ecosystem: str | None,
    name: str | None,
) -> tuple[bool, str | None]:
    """Return (affected, matched_range_description) using OSV ranges/versions."""
    if not version:
        return False, None
    eco = (ecosystem or "generic").lower()
    purl_key = purl_base_key(purl)
    for package in vulnerability.affected_packages:
        package_purl = purl_base_key(package.get("purl"))
        package_name = (package.get("name") or "").lower()
        purl_match = bool(purl_key and package_purl and purl_key == package_purl)
        name_match = bool(name and package_name and package_name == name.lower())
        if not (purl_match or name_match):
            continue
        if version in (package.get("versions") or []):
            return True, f"explicit version list match ({version})"
        ranges = package.get("ranges") or []
        if is_version_affected(version, ranges, eco):
            for rng in ranges:
                events = rng.get("events") or []
                if is_version_affected(version, [rng], eco):
                    rendered = ", ".join(
                        f"{key} {value}" for event in events for key, value in event.items()
                    )
                    return True, rendered[:300]
            return True, "version range match"
    return False, None


# --------------------------------------------------------------------------
# CISA KEV
# --------------------------------------------------------------------------
def fetch_kev(db: Session) -> tuple[dict[str, dict[str, Any]], SourceStatus]:
    try:
        response = http_client.request(
            db,
            source="kev",
            cache_key="catalog",
            method="GET",
            url=settings.kev_url,
            ttl_hours=24,
        )
    except Exception as exc:  # noqa: BLE001
        record_source_sync(db, "kev", ok=False, error=str(exc))
        return {}, SourceStatus("kev", False, True, None, str(exc)[:300])
    catalog = response.payload or {}
    index: dict[str, dict[str, Any]] = {}
    for entry in catalog.get("vulnerabilities") or []:
        if isinstance(entry, dict) and entry.get("cveID"):
            index[str(entry["cveID"]).upper()] = entry
    record_source_sync(db, "kev", ok=True, count=len(index))
    return index, SourceStatus(
        "kev", response.source_available, response.stale, response.fetched_at, None, len(index)
    )


def apply_kev(vulnerability: NormalizedVulnerability, kev_index: dict[str, dict[str, Any]]) -> None:
    if not vulnerability.cve_id:
        return
    entry = kev_index.get(vulnerability.cve_id.upper())
    if not entry:
        return
    vulnerability.is_known_exploited = True
    vulnerability.kev_due_date = _parse_date(entry.get("dueDate"))
    vulnerability.kev_required_action = entry.get("requiredAction")
    if "kev" not in vulnerability.data_sources:
        vulnerability.data_sources.append("kev")
    vulnerability.raw_records.append(("kev", vulnerability.cve_id.upper(), entry))
    if vulnerability.severity in {"unknown", "low", "medium"}:
        # KEV inclusion is an exploitation signal, not a severity claim; we only
        # record it and never overwrite an authoritative CVSS-derived severity.
        pass


# --------------------------------------------------------------------------
# FIRST EPSS
# --------------------------------------------------------------------------
def fetch_epss(db: Session, cve_ids: Iterable[str]) -> tuple[dict[str, dict[str, Any]], SourceStatus]:
    index: dict[str, dict[str, Any]] = {}
    available = True
    stale = False
    fetched: datetime | None = None
    message: str | None = None
    for cve in sorted({c for c in cve_ids if c and CVE_RE.match(c)}):
        try:
            response = http_client.request(
                db,
                source="epss",
                cache_key=cve.upper(),
                method="GET",
                url=settings.epss_api_url,
                params={"cve": cve.upper()},
                ttl_hours=12,
            )
            available = available and response.source_available
            stale = stale or response.stale
            fetched = fetched or response.fetched_at
            for entry in (response.payload or {}).get("data") or []:
                if isinstance(entry, dict) and entry.get("cve"):
                    index[str(entry["cve"]).upper()] = entry
        except Exception as exc:  # noqa: BLE001
            available = False
            message = str(exc)[:300]
    record_source_sync(db, "epss", ok=available, error=message, count=len(index))
    return index, SourceStatus("epss", available, stale, fetched, message, len(index))


def apply_epss(vulnerability: NormalizedVulnerability, epss_index: dict[str, dict[str, Any]]) -> None:
    if not vulnerability.cve_id:
        return
    entry = epss_index.get(vulnerability.cve_id.upper())
    if not entry:
        return
    score = entry.get("epss")
    vulnerability.epss_score = float(score) if isinstance(score, (int, float, str)) else None
    percentile = entry.get("percentile")
    vulnerability.epss_percentile = (
        float(percentile) if isinstance(percentile, (int, float, str)) else None
    )
    vulnerability.epss_date = _parse_date(entry.get("date"))
    if "epss" not in vulnerability.data_sources:
        vulnerability.data_sources.append("epss")
    vulnerability.raw_records.append(("epss", vulnerability.cve_id.upper(), entry))


# --------------------------------------------------------------------------
# NVD (CVE enrichment)
# --------------------------------------------------------------------------
def enrich_with_nvd(
    db: Session, vulnerability: NormalizedVulnerability
) -> SourceStatus | None:
    if not vulnerability.cve_id:
        return None
    if vulnerability.cvss_score is not None and vulnerability.summary:
        return None
    headers = {}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key
    try:
        response = http_client.request(
            db,
            source="nvd",
            cache_key=vulnerability.cve_id.upper(),
            method="GET",
            url=settings.nvd_api_url,
            params={"cveId": vulnerability.cve_id.upper()},
            headers=headers or None,
            ttl_hours=72,
        )
    except Exception as exc:  # noqa: BLE001
        record_source_sync(db, "nvd", ok=False, error=str(exc))
        return SourceStatus("nvd", False, True, None, str(exc)[:300])

    payload = response.payload or {}
    entries = payload.get("vulnerabilities") or []
    if not entries:
        return SourceStatus("nvd", response.source_available, response.stale, response.fetched_at, "no record")
    cve = entries[0].get("cve") or {}
    descriptions = cve.get("descriptions") or []
    english = next((d.get("value") for d in descriptions if d.get("lang") == "en"), None)
    if english and not vulnerability.details:
        vulnerability.details = english
    if english and not vulnerability.summary:
        vulnerability.summary = english[:500]
    metrics = cve.get("metrics") or {}
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        for metric in metrics.get(key) or []:
            data = metric.get("cvssData") or {}
            if data.get("baseScore") is not None and vulnerability.cvss_score is None:
                vulnerability.cvss_score = float(data["baseScore"])
                vulnerability.cvss_vector = data.get("vectorString")
                vulnerability.cvss_version = version
                vulnerability.severity = severity_from_cvss(vulnerability.cvss_score)
                break
        if vulnerability.cvss_score is not None:
            break
    references = [
        {"type": "nvd", "url": ref.get("url")}
        for ref in cve.get("references") or []
        if isinstance(ref, dict) and ref.get("url")
    ]
    if references:
        existing = {r.get("url") for r in vulnerability.references}
        vulnerability.references.extend(r for r in references if r["url"] not in existing)
    vulnerability.published_at = vulnerability.published_at or _parse_dt(cve.get("published"))
    vulnerability.modified_at = vulnerability.modified_at or _parse_dt(cve.get("lastModified"))
    if "nvd" not in vulnerability.data_sources:
        vulnerability.data_sources.append("nvd")
    vulnerability.raw_records.append(("nvd", vulnerability.cve_id.upper(), cve))
    record_source_sync(db, "nvd", ok=True, count=1)
    return SourceStatus("nvd", response.source_available, response.stale, response.fetched_at, None, 1)
