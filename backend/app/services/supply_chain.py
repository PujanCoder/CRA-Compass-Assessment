"""Supply-chain intelligence: licence posture and end-of-life detection.

EOL data comes from the public endoflife.date API when the network is
available.  When it is not, a small, dated, curated table is used and every
result is labelled with its source so nobody mistakes the fallback for fresh
data.  Nothing here is exhaustive; an empty result means "not checked", not
"supported".
"""

from __future__ import annotations

import json
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

import httpx

from app.core.config import settings
from app.core.logging import get_logger
from app.models.product import SBOM, SBOMComponent

logger = get_logger(__name__)

# Curated fallback: product slug -> (last supported release, end-of-support date).
# Verified against endoflife.date on 2026-12-01; re-check before relying on it.
CURATED_EOL: dict[str, tuple[str, date, str]] = {
    "python": ("3.8", date(2024, 10, 7), "https://endoflife.date/python"),
    "django": ("3.2", date(2024, 4, 1), "https://endoflife.date/django"),
    "nodejs": ("16", date(2023, 9, 11), "https://endoflife.date/nodejs"),
    "php": ("7.4", date(2022, 11, 28), "https://endoflife.date/php"),
    "ruby": ("2.7", date(2023, 3, 31), "https://endoflife.date/ruby"),
    "postgresql": ("11", date(2023, 11, 9), "https://endoflife.date/postgresql"),
    "mysql": ("5.7", date(2023, 10, 21), "https://endoflife.date/mysql"),
    "spring-boot": ("2.7", date(2023, 11, 24), "https://endoflife.date/spring-boot"),
    "log4j": ("1", date(2015, 8, 5), "https://endoflife.date/apache-log4j"),
    "openssl": ("1.1.1", date(2023, 9, 11), "https://endoflife.date/openssl"),
}

# Licence families, deliberately coarse.  A licence not listed is "unknown".
COPYLEFT = {
    "gpl-2.0", "gpl-2.0-only", "gpl-2.0-or-later", "gpl-3.0", "gpl-3.0-only",
    "gpl-3.0-or-later", "agpl-3.0", "agpl-3.0-only", "agpl-3.0-or-later",
    "lgpl-2.1", "lgpl-2.1-only", "lgpl-3.0", "mpl-2.0", "eupl-1.2", "cddl-1.0",
}
PERMISSIVE = {
    "mit", "apache-2.0", "bsd-2-clause", "bsd-3-clause", "isc", "0bsd",
    "unlicense", "cc0-1.0", "zlib", "python-2.0", "psf-2.0",
}
NO_LICENCE_TOKENS = {"", "none", "noassertion", "unknown", "n/a"}


def _normalise_license(value: str) -> str:
    return value.strip().lower().replace("_", "-")


def classify_license(value: str) -> str:
    token = _normalise_license(value)
    if token in NO_LICENCE_TOKENS:
        return "unknown"
    if any(token.startswith(prefix) for prefix in COPYLEFT):
        return "copyleft"
    if token in PERMISSIVE:
        return "permissive"
    if token.startswith("cc-by"):
        return "permissive"
    if token.startswith("proprietary") or token.startswith("commercial"):
        return "proprietary"
    return "other"


def license_summary(components: list[SBOMComponent]) -> dict[str, Any]:
    counts: dict[str, int] = {}
    families: dict[str, int] = {}
    unlicensed: list[dict[str, Any]] = []
    for component in components:
        licenses = component.licenses or []
        if not licenses:
            unlicensed.append({"name": component.name, "version": component.version})
            families["unknown"] = families.get("unknown", 0) + 1
            continue
        for licence in licenses:
            counts[licence] = counts.get(licence, 0) + 1
            family = classify_license(licence)
            families[family] = families.get(family, 0) + 1
    return {
        "total_components": len(components),
        "distinct_licenses": len(counts),
        "licenses": sorted(
            ({"license": name, "components": count, "family": classify_license(name)} for name, count in counts.items()),
            key=lambda item: item["components"],
            reverse=True,
        ),
        "families": families,
        "components_without_license": unlicensed[:100],
        "components_without_license_count": len(unlicensed),
    }


def _slug_candidates(component: SBOMComponent) -> list[str]:
    name = (component.name or "").lower()
    ecosystem = (component.ecosystem or "").lower()
    candidates = [name]
    if name.startswith("org.") or name.startswith("com."):
        candidates.append(name.split(".")[-1])
    if ecosystem in {"pypi", "npm", "nuget", "maven"} and "/" in name:
        candidates.append(name.split("/")[-1])
    return [candidate for candidate in dict.fromkeys(candidates) if candidate]


def _query_endoflife(slug: str) -> list[dict[str, Any]] | None:
    if settings.offline_mode:
        return None
    try:
        response = httpx.get(
            f"https://endoflife.date/api/{slug}.json",
            timeout=min(settings.http_timeout_seconds, 6.0),
            headers={"User-Agent": "CRA-Compass/1.0"},
            follow_redirects=False,
        )
        response.raise_for_status()
        payload = response.json()
    except Exception:  # noqa: BLE001 - offline is a normal condition
        return None
    return payload if isinstance(payload, list) else None


def detect_eol(
    components: list[SBOMComponent], *, use_network: bool | None = None
) -> dict[str, Any]:
    network_allowed = settings.endoflife_lookup_enabled if use_network is None else use_network
    results: list[dict[str, Any]] = []
    checked_slugs: set[str] = set()

    for component in components:
        for slug in _slug_candidates(component):
            if slug in CURATED_EOL and slug not in checked_slugs:
                checked_slugs.add(slug)
            if slug not in CURATED_EOL and slug not in checked_slugs:
                continue
            if component.ecosystem and slug not in {"python", "nodejs", "php", "ruby"} and component.ecosystem not in {"maven", "nuget", "pypi", "npm", "golang", "composer", "gem"}:
                continue

            source = "curated"
            cycles = _query_endoflife(slug) if network_allowed else None
            if cycles:
                source = "endoflife.date"
                eol_entry = next(
                    (
                        cycle
                        for cycle in cycles
                        if str(cycle.get("cycle", "")).split(".")[0]
                        == str(component.version or "").split(".")[0]
                    ),
                    None,
                )
                if eol_entry is None:
                    continue
                eol_value = eol_entry.get("eol")
                if eol_value in (None, False):
                    continue
                results.append(
                    {
                        "component": component.name,
                        "version": component.version,
                        "ecosystem": component.ecosystem,
                        "cycle": eol_entry.get("cycle"),
                        "eol": eol_value if isinstance(eol_value, str) else "true",
                        "latest": eol_entry.get("latest"),
                        "source": source,
                        "source_url": f"https://endoflife.date/{slug}",
                    }
                )
                break

            last_cycle, eol_date, url = CURATED_EOL[slug]
            installed = (component.version or "").split(".")
            reference = last_cycle.split(".")
            if installed and reference and installed[0] == reference[0]:
                try:
                    major_minor = tuple(int(part) for part in installed[:2] if part.isdigit())
                    ref = tuple(int(part) for part in reference[:2] if part.isdigit())
                except ValueError:
                    continue
                if major_minor and ref and major_minor <= ref and eol_date <= datetime.now(UTC).date():
                    results.append(
                        {
                            "component": component.name,
                            "version": component.version,
                            "ecosystem": component.ecosystem,
                            "cycle": last_cycle,
                            "eol": eol_date.isoformat(),
                            "latest": None,
                            "source": source,
                            "source_url": url,
                        }
                    )
            break

    return {
        "checked_at": datetime.now(UTC).isoformat(),
        "network_used": network_allowed and bool(checked_slugs),
        "end_of_life": results,
        "count": len(results),
        "note": (
            "EOL detection covers a small set of well-known runtimes and frameworks. "
            "An empty result means 'not checked', not 'supported'."
        ),
    }


def unsupported_components(components: list[SBOMComponent]) -> list[dict[str, Any]]:
    """Components with no version, no purl or no licence cannot be tracked reliably."""
    findings: list[dict[str, Any]] = []
    for component in components:
        reasons = []
        if not component.version:
            reasons.append("no_version")
        if not component.purl:
            reasons.append("no_purl")
        if not component.licenses:
            reasons.append("no_license")
        if reasons:
            findings.append(
                {
                    "name": component.name,
                    "version": component.version,
                    "purl": component.purl,
                    "reasons": reasons,
                }
            )
    return findings


def supply_chain_report(db: Session, sbom: SBOM, *, use_network: bool | None = None) -> dict[str, Any]:
    components = list(
        db.execute(select(SBOMComponent).where(SBOMComponent.sbom_id == sbom.id)).scalars().all()
    )
    duplicates: dict[str, list[dict[str, Any]]] = {}
    for component in components:
        key = (component.purl or component.name).lower()
        duplicates.setdefault(key, []).append(
            {"name": component.name, "version": component.version, "id": str(component.id)}
        )
    duplicate_groups = [entries for entries in duplicates.values() if len(entries) > 1]

    return {
        "sbom_id": str(sbom.id),
        "licenses": license_summary(components),
        "end_of_life": detect_eol(components, use_network=use_network),
        "unsupported": unsupported_components(components),
        "duplicates": duplicate_groups[:50],
        "duplicate_groups": len(duplicate_groups),
        "component_types": _type_counts(components),
    }


def _type_counts(components: list[SBOMComponent]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for component in components:
        key = component.component_type or "unknown"
        counts[key] = counts.get(key, 0) + 1
    return counts


def report_as_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, default=str)
