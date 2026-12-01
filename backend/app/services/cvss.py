"""CVSS v3.0 / v3.1 base score calculation.

Used when a source supplies a CVSS vector but no numeric score (common in OSV
records).  Implements the specification formula directly so no external
service is required.
"""

from __future__ import annotations

import math

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(value: float) -> float:
    """CVSS 3.1 Appendix A round-up function."""
    integer = int(round(value * 100000))
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    metrics: dict[str, str] = {}
    for part in vector.split("/"):
        if ":" in part:
            key, value = part.split(":", 1)
            metrics[key.strip().upper()] = value.strip().upper()
    return metrics


def base_score(vector: str) -> float | None:
    try:
        metrics = parse_vector(vector)
        scope_changed = metrics["S"] == "C"
        iss = 1 - (
            (1 - CIA[metrics["C"]]) * (1 - CIA[metrics["I"]]) * (1 - CIA[metrics["A"]])
        )
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
            privileges = PR_CHANGED[metrics["PR"]]
        else:
            impact = 6.42 * iss
            privileges = PR_UNCHANGED[metrics["PR"]]
        exploitability = 8.22 * AV[metrics["AV"]] * AC[metrics["AC"]] * privileges * UI[metrics["UI"]]
        if impact <= 0:
            return 0.0
        if scope_changed:
            return _roundup(min(1.08 * (impact + exploitability), 10))
        return _roundup(min(impact + exploitability, 10))
    except (KeyError, ValueError):
        return None


def score_from_severity_label(label: str | None) -> float | None:
    if not label:
        return None
    mapping = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.0}
    return mapping.get(label.strip().upper())
