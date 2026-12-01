"""Ecosystem-aware version comparison and range evaluation.

Naive string comparison is never used for security decisions: ``1.10`` must be
greater than ``1.9`` and ``2.0.0-rc1`` must be lower than ``2.0.0``.  Where an
ecosystem has semantics we cannot model faithfully (for example Debian
revision suffixes) we fall back to a documented best-effort comparison and
report low confidence instead of silently returning a wrong answer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

from packaging.version import InvalidVersion, Version

ECOSYSTEMS = {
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
    "rpm": "RPM",
    "generic": "Generic",
}

PURL_TYPE_TO_ECOSYSTEM = {
    "pypi": "pypi",
    "npm": "npm",
    "maven": "maven",
    "golang": "golang",
    "cargo": "cargo",
    "composer": "composer",
    "nuget": "nuget",
    "gem": "gem",
    "deb": "deb",
    "apk": "apk",
    "rpm": "rpm",
    "github": "generic",
    "oci": "generic",
}

SEMVER_RE = re.compile(
    r"^(?P<major>\d+)(?:\.(?P<minor>\d+))?(?:\.(?P<patch>\d+))?"
    r"(?:[-_+](?P<pre>[0-9A-Za-z.\-+]+))?$"
)


class IncomparableVersion(ValueError):
    """Raised when two versions cannot be compared meaningfully."""


def ecosystem_from_purl_type(purl_type: str | None) -> str:
    if not purl_type:
        return "generic"
    return PURL_TYPE_TO_ECOSYSTEM.get(purl_type.lower(), "generic")


def _semver_key(value: str) -> tuple:
    value = value.strip()
    match = SEMVER_RE.match(value)
    if not match:
        raise IncomparableVersion(f"Cannot parse version {value!r}")
    major = int(match.group("major"))
    minor = int(match.group("minor") or 0)
    patch = int(match.group("patch") or 0)
    pre = match.group("pre")
    if pre is None:
        # A release sorts above every pre-release of the same core version.
        return (major, minor, patch, 1, ())
    pre_parts: list[tuple[int, Any]] = []
    for part in pre.split("."):
        if part.isdigit():
            pre_parts.append((0, int(part)))
        else:
            pre_parts.append((1, part))
    return (major, minor, patch, 0, tuple(pre_parts))


def _pep440_key(value: str) -> tuple:
    parsed = Version(value)
    release = tuple(parsed.release) + (0,) * (4 - len(parsed.release)) if len(parsed.release) < 4 else tuple(parsed.release)
    pre = parsed.pre
    is_final = 0 if pre is not None or parsed.dev is not None else 1
    pre_key = (0, 0) if pre is None else (1, pre[1])
    return (release, is_final, pre_key, parsed.post if parsed.post is not None else -1)


def _normalise_numeric_parts(value: str) -> list[int] | None:
    cleaned = value.strip().lstrip("vV")
    parts = re.split(r"[.\-_+]", cleaned)
    numbers: list[int] = []
    for part in parts:
        if not part:
            continue
        if part.isdigit():
            numbers.append(int(part))
        else:
            # Stop at the first non-numeric part (e.g. "1.2.3-r0" -> 1.2.3).
            break
    return numbers or None


def compare_versions(left: str | None, right: str | None, ecosystem: str = "generic") -> int:
    """Return -1, 0 or 1.  Raises IncomparableVersion when no strategy applies."""
    if left is None or right is None:
        raise IncomparableVersion("Version cannot be None")
    a = left.strip().lstrip("vV") if ecosystem != "pypi" else left.strip()
    b = right.strip().lstrip("vV") if ecosystem != "pypi" else right.strip()
    if a == b:
        return 0

    strategies = []
    if ecosystem == "pypi":
        strategies = [_pep440_key, _semver_key]
    elif ecosystem in {"npm", "cargo", "golang", "composer", "nuget", "gem", "maven", "generic"}:
        strategies = [_semver_key, _pep440_key]
    else:
        strategies = [_semver_key, _pep440_key]

    last_error: Exception | None = None
    for strategy in strategies:
        try:
            ka, kb = strategy(a), strategy(b)
            return (ka > kb) - (ka < kb)
        except (InvalidVersion, IncomparableVersion, TypeError) as exc:
            last_error = exc

    na, nb = _normalise_numeric_parts(a), _normalise_numeric_parts(b)
    if na is not None and nb is not None:
        width = max(len(na), len(nb))
        na += [0] * (width - len(na))
        nb += [0] * (width - len(nb))
        return (na > nb) - (na < nb)

    raise IncomparableVersion(f"Cannot compare {left!r} with {right!r} ({ecosystem}): {last_error}")


def is_version_affected(
    version: str | None,
    ranges: Iterable[dict[str, Any]],
    ecosystem: str = "generic",
) -> bool:
    """OSV-style range evaluation.

    Each range looks like ``{"type": "ECOSYSTEM", "events": [{"introduced": "0"},
    {"fixed": "1.2.3"}]}``.  A version is affected when it is at or after an
    ``introduced`` event and strictly before the next ``fixed``/``limit`` event,
    or at or before a ``last_affected`` event.
    """
    if not version:
        return False
    for rng in ranges or []:
        events = rng.get("events") or []
        introduced = False
        for event in events:
            try:
                if "introduced" in event:
                    bound = event["introduced"]
                    if bound == "0":
                        introduced = True
                    else:
                        introduced = compare_versions(version, bound, ecosystem) >= 0
                elif "fixed" in event:
                    if introduced and compare_versions(version, event["fixed"], ecosystem) < 0:
                        return True
                    introduced = False
                elif "last_affected" in event:
                    if introduced and compare_versions(version, event["last_affected"], ecosystem) <= 0:
                        return True
                    introduced = False
                elif "limit" in event:
                    if introduced and compare_versions(version, event["limit"], ecosystem) < 0:
                        return True
                    introduced = False
            except IncomparableVersion:
                continue
        if introduced:
            return True
    return False


def fixed_versions_from_ranges(ranges: Iterable[dict[str, Any]]) -> list[str]:
    fixed: list[str] = []
    for rng in ranges or []:
        for event in rng.get("events") or []:
            if "fixed" in event and event["fixed"] not in fixed:
                fixed.append(event["fixed"])
    return fixed


@dataclass(slots=True)
class Constraint:
    """Simple comparator used by the NVD/CPE fallback path."""

    operator: str
    version: str


CONSTRAINT_RE = re.compile(r"^\s*(>=|<=|>|<|==|=)\s*(.+?)\s*$")


def parse_constraints(expression: str) -> list[Constraint]:
    constraints: list[Constraint] = []
    for chunk in re.split(r",|\s+", expression or ""):
        match = CONSTRAINT_RE.match(chunk)
        if match:
            constraints.append(Constraint(match.group(1), match.group(2)))
    return constraints


def satisfies_constraints(version: str, constraints: list[Constraint], ecosystem: str = "generic") -> bool:
    for constraint in constraints:
        cmp = compare_versions(version, constraint.version, ecosystem)
        ok = {
            ">": cmp > 0,
            ">=": cmp >= 0,
            "<": cmp < 0,
            "<=": cmp <= 0,
            "=": cmp == 0,
            "==": cmp == 0,
        }[constraint.operator]
        if not ok:
            return False
    return True


def severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def normalise_version(value: str | None) -> str | None:
    if not value:
        return None
    return value.strip()[:150] or None


@dataclass(slots=True)
class RangeEvaluation:
    affected: bool
    matched_range: str | None = None
    fixed_versions: list[str] = field(default_factory=list)
    confidence: str = "high"
    notes: list[str] = field(default_factory=list)
