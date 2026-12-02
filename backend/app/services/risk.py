"""Explainable contextual risk scoring.

The score this module produces is a CRA Compass *priority* score on a 0-100
scale.  It is not CVSS, it is not EPSS, and it is never presented as either.
Every point is attributable to a named factor with the evidence that produced
it, so an analyst can argue with the arithmetic instead of guessing at it.

Weights are configuration, not code: ``RISK_WEIGHTS`` can be overridden with
the ``risk_weights`` environment variable (JSON object).
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import get_logger
from app.models.enums import (
    AssessmentStatus,
    ProductCriticality,
    ReachabilityLevel,
    RiskBand,
    Severity,
    VEXStatus,
)
from app.models.intelligence import ProductRiskSnapshot
from app.models.product import Product, SBOMComponent
from app.models.security import (
    ExploitabilityAssessment,
    ProductVulnerability,
    VEXStatement,
    Vulnerability,
)

logger = get_logger(__name__)

SCORE_MODEL = "cra-compass-contextual-v1"

DEFAULT_WEIGHTS: dict[str, float] = {
    "cvss": 25.0,           # scaled by cvss/10
    "epss": 20.0,           # scaled by epss probability
    "kev": 20.0,            # flat when the CVE is in the KEV catalogue
    "reachability": 15.0,   # how far reachability evidence goes
    "exposure": 10.0,       # product is reachable from the internet
    "criticality": 5.0,     # business criticality of the product
    "patch_available": -5.0,
    "mitigation": -10.0,
}

DEFAULT_THRESHOLDS: dict[str, float] = {
    "critical": 80.0,
    "high": 60.0,
    "medium": 35.0,
    "low": 1.0,
}

REACHABILITY_FRACTION = {
    ReachabilityLevel.NONE: 0.0,
    ReachabilityLevel.DEPENDENCY_PRESENCE: 0.3,
    ReachabilityLevel.STATIC_CALL_PATH: 0.65,
    ReachabilityLevel.RUNTIME_EVIDENCE: 1.0,
    ReachabilityLevel.MANUAL_ASSESSMENT: 0.5,
    ReachabilityLevel.UNKNOWN: 0.15,
}

CRITICALITY_FRACTION = {
    ProductCriticality.LOW: 0.2,
    ProductCriticality.MEDIUM: 0.5,
    ProductCriticality.HIGH: 0.8,
    ProductCriticality.CRITICAL: 1.0,
}


@dataclass(slots=True)
class RiskFactor:
    key: str
    label: str
    weight: float
    fraction: float
    contribution: float
    evidence: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "label": self.label,
            "weight": self.weight,
            "fraction": round(self.fraction, 4),
            "contribution": round(self.contribution, 2),
            "evidence": self.evidence,
        }


@dataclass(slots=True)
class FindingRisk:
    vulnerability_id: uuid.UUID
    canonical_id: str
    score: float
    band: RiskBand
    factors: list[RiskFactor] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "vulnerability_id": str(self.vulnerability_id),
            "canonical_id": self.canonical_id,
            "score": self.score,
            "band": self.band.value,
            "factors": [factor.as_dict() for factor in self.factors],
            "actions": self.actions,
        }


def _weights() -> dict[str, float]:
    override = getattr(settings, "risk_weights", None)
    if not override:
        return dict(DEFAULT_WEIGHTS)
    try:
        parsed = json.loads(override) if isinstance(override, str) else dict(override)
    except (TypeError, ValueError):
        logger.warning("risk_weights_invalid", extra={"extra_data": {"value": str(override)[:200]}})
        return dict(DEFAULT_WEIGHTS)
    merged = dict(DEFAULT_WEIGHTS)
    merged.update({k: float(v) for k, v in parsed.items() if k in DEFAULT_WEIGHTS})
    return merged


def _thresholds() -> dict[str, float]:
    override = getattr(settings, "risk_thresholds", None)
    if not override:
        return dict(DEFAULT_THRESHOLDS)
    try:
        parsed = json.loads(override) if isinstance(override, str) else dict(override)
    except (TypeError, ValueError):
        return dict(DEFAULT_THRESHOLDS)
    merged = dict(DEFAULT_THRESHOLDS)
    merged.update({k: float(v) for k, v in parsed.items() if k in DEFAULT_THRESHOLDS})
    return merged


def band_for(score: float) -> RiskBand:
    thresholds = _thresholds()
    if score >= thresholds["critical"]:
        return RiskBand.CRITICAL
    if score >= thresholds["high"]:
        return RiskBand.HIGH
    if score >= thresholds["medium"]:
        return RiskBand.MEDIUM
    if score >= thresholds["low"]:
        return RiskBand.LOW
    return RiskBand.INFO


def score_finding(
    *,
    vulnerability: Vulnerability,
    assessment: ExploitabilityAssessment | None,
    product: Product,
    fixed_version: str | None,
    vex: VEXStatement | None,
) -> FindingRisk:
    weights = _weights()
    factors: list[RiskFactor] = []
    actions: list[str] = []

    if vulnerability.cvss_score is not None:
        fraction = max(0.0, min(1.0, float(vulnerability.cvss_score) / 10.0))
        factors.append(
            RiskFactor(
                "cvss",
                "CVSS base score",
                weights["cvss"],
                fraction,
                weights["cvss"] * fraction,
                f"CVSS {vulnerability.cvss_score} ({vulnerability.cvss_version or 'n/a'}) reported by "
                f"{', '.join(vulnerability.data_sources) or 'unknown source'}",
            )
        )
    else:
        factors.append(
            RiskFactor("cvss", "CVSS base score", weights["cvss"], 0.0, 0.0, "No CVSS score published")
        )

    if vulnerability.epss_score is not None:
        fraction = max(0.0, min(1.0, float(vulnerability.epss_score)))
        factors.append(
            RiskFactor(
                "epss",
                "EPSS exploitation probability",
                weights["epss"],
                fraction,
                weights["epss"] * fraction,
                f"EPSS {vulnerability.epss_score:.4f} retrieved {vulnerability.epss_date or 'unknown date'}",
            )
        )
    else:
        factors.append(
            RiskFactor("epss", "EPSS exploitation probability", weights["epss"], 0.0, 0.0, "No EPSS score cached")
        )

    kev_fraction = 1.0 if vulnerability.is_known_exploited else 0.0
    factors.append(
        RiskFactor(
            "kev",
            "CISA KEV listing",
            weights["kev"],
            kev_fraction,
            weights["kev"] * kev_fraction,
            "Listed in the CISA Known Exploited Vulnerabilities catalogue"
            if vulnerability.is_known_exploited
            else "Not listed in the KEV catalogue",
        )
    )

    reachability = assessment.reachability if assessment else ReachabilityLevel.UNKNOWN
    reach_fraction = REACHABILITY_FRACTION.get(reachability, 0.15)
    factors.append(
        RiskFactor(
            "reachability",
            "Reachability evidence",
            weights["reachability"],
            reach_fraction,
            weights["reachability"] * reach_fraction,
            f"Reachability classified as '{reachability.value}'"
            + (f" by assessment {assessment.id}" if assessment else " (no assessment recorded)"),
        )
    )

    exposure_fraction = 1.0 if product.internet_exposed else 0.0
    factors.append(
        RiskFactor(
            "exposure",
            "Internet exposure",
            weights["exposure"],
            exposure_fraction,
            weights["exposure"] * exposure_fraction,
            "Product is marked as internet-exposed" if product.internet_exposed else "Product is not marked as internet-exposed",
        )
    )

    criticality_fraction = CRITICALITY_FRACTION.get(product.criticality, 0.5)
    factors.append(
        RiskFactor(
            "criticality",
            "Product criticality",
            weights["criticality"],
            criticality_fraction,
            weights["criticality"] * criticality_fraction,
            f"Product criticality is '{product.criticality.value}'",
        )
    )

    patch_fraction = 1.0 if fixed_version else 0.0
    factors.append(
        RiskFactor(
            "patch_available",
            "Fixed version available",
            weights["patch_available"],
            patch_fraction,
            weights["patch_available"] * patch_fraction,
            f"Fixed in {fixed_version}" if fixed_version else "No fixed version published",
        )
    )

    mitigation_fraction = 0.0
    mitigation_evidence = "No mitigation or not-affected statement recorded"
    if vex is not None and vex.status is VEXStatus.NOT_AFFECTED:
        mitigation_fraction = 1.0
        mitigation_evidence = f"VEX statement {vex.id} asserts not affected ({vex.justification or 'no justification'})"
    elif assessment is not None and assessment.status is AssessmentStatus.NOT_AFFECTED:
        mitigation_fraction = 0.5
        mitigation_evidence = f"Assessment {assessment.id} concluded not affected"
    factors.append(
        RiskFactor(
            "mitigation",
            "Compensating controls",
            weights["mitigation"],
            mitigation_fraction,
            weights["mitigation"] * mitigation_fraction,
            mitigation_evidence,
        )
    )

    raw = sum(factor.contribution for factor in factors)
    score = round(max(0.0, min(100.0, raw)), 2)

    if fixed_version:
        actions.append(f"Upgrade to {fixed_version} (published fix).")
    else:
        actions.append("No fixed version is published; apply vendor mitigations and monitor the advisory.")
    if product.internet_exposed and reachability in {
        ReachabilityLevel.DEPENDENCY_PRESENCE,
        ReachabilityLevel.UNKNOWN,
    }:
        actions.append("Confirm whether the vulnerable code path is reachable from the exposed interface.")
    if vulnerability.is_known_exploited:
        actions.append("Treat as actively exploited: prioritise containment and evidence of exploitation checks.")
    if assessment is not None and assessment.review_status.value == "pending":
        actions.append("Complete analyst review of the exploitability assessment.")

    return FindingRisk(
        vulnerability_id=vulnerability.id,
        canonical_id=vulnerability.canonical_id,
        score=score,
        band=band_for(score),
        factors=factors,
        actions=actions,
    )


def _latest_assessment(
    db: Session, organisation_id: uuid.UUID, product_id: uuid.UUID, vulnerability_id: uuid.UUID
) -> ExploitabilityAssessment | None:
    return db.execute(
        select(ExploitabilityAssessment)
        .where(
            ExploitabilityAssessment.organisation_id == organisation_id,
            ExploitabilityAssessment.product_id == product_id,
            ExploitabilityAssessment.vulnerability_id == vulnerability_id,
        )
        .order_by(ExploitabilityAssessment.assessed_at.desc())
    ).scalars().first()


def _latest_vex(
    db: Session, organisation_id: uuid.UUID, product_id: uuid.UUID, vulnerability_id: uuid.UUID
) -> VEXStatement | None:
    return db.execute(
        select(VEXStatement)
        .where(
            VEXStatement.organisation_id == organisation_id,
            VEXStatement.product_id == product_id,
            VEXStatement.vulnerability_id == vulnerability_id,
        )
        .order_by(VEXStatement.created_at.desc())
    ).scalars().first()


def compute_product_risk(db: Session, product: Product, *, top_n: int = 10) -> dict[str, Any]:
    rows = db.execute(
        select(ProductVulnerability, Vulnerability)
        .join(Vulnerability, Vulnerability.id == ProductVulnerability.vulnerability_id)
        .where(
            ProductVulnerability.organisation_id == product.organisation_id,
            ProductVulnerability.product_id == product.id,
            ProductVulnerability.status != "resolved",
        )
    ).all()

    findings: list[FindingRisk] = []
    for association, vulnerability in rows:
        findings.append(
            score_finding(
                vulnerability=vulnerability,
                assessment=_latest_assessment(
                    db, product.organisation_id, product.id, vulnerability.id
                ),
                product=product,
                fixed_version=association.fixed_version,
                vex=_latest_vex(db, product.organisation_id, product.id, vulnerability.id),
            )
        )

    findings.sort(key=lambda item: item.score, reverse=True)
    unresolved = db.execute(
        select(func.count())
        .select_from(ExploitabilityAssessment)
        .where(
            ExploitabilityAssessment.organisation_id == product.organisation_id,
            ExploitabilityAssessment.product_id == product.id,
            ExploitabilityAssessment.status.in_(
                [
                    AssessmentStatus.POTENTIALLY_AFFECTED,
                    AssessmentStatus.UNDER_INVESTIGATION,
                    AssessmentStatus.INSUFFICIENT_EVIDENCE,
                    AssessmentStatus.CONFIRMED_AFFECTED,
                ]
            ),
        )
    ).scalar_one()

    top = findings[:5]
    max_score = findings[0].score if findings else 0.0
    top_mean = (sum(item.score for item in top) / len(top)) if top else 0.0
    unresolved_ratio = (unresolved / len(findings)) if findings else 0.0
    product_score = round(min(100.0, 0.6 * max_score + 0.3 * top_mean + 10.0 * unresolved_ratio), 2)

    explanation = [
        f"Highest single finding scores {max_score:.2f}.",
        f"Mean of the top {len(top)} findings is {top_mean:.2f}.",
        f"{unresolved} unresolved assessment(s) across {len(findings)} finding(s) add "
        f"{10.0 * unresolved_ratio:.2f}.",
        "Aggregate: 0.6 x max + 0.3 x top-mean + 10 x unresolved-ratio, capped at 100.",
        f"Model {SCORE_MODEL}; this is a CRA Compass priority score, not CVSS or EPSS.",
    ]

    recommendations: list[str] = []
    if findings:
        recommendations.extend(findings[0].actions[:3])
    if unresolved:
        recommendations.append(f"Review the {unresolved} assessment(s) still awaiting a decision.")
    if not findings:
        recommendations.append("No open findings for this product; keep the SBOM and sync schedule current.")

    return {
        "product_id": str(product.id),
        "score": product_score,
        "band": band_for(product_score).value,
        "model": SCORE_MODEL,
        "counts": {
            "findings": len(findings),
            "critical": sum(1 for item in findings if item.band is RiskBand.CRITICAL),
            "high": sum(1 for item in findings if item.band is RiskBand.HIGH),
            "kev": sum(
                1 for association, vulnerability in rows if vulnerability.is_known_exploited
            ),
            "unresolved_assessments": unresolved,
        },
        "explanation": explanation,
        "recommendations": recommendations,
        "findings": [item.as_dict() for item in findings[:top_n]],
        "weights": _weights(),
        "thresholds": _thresholds(),
        "computed_at": datetime.now(UTC).isoformat(),
    }


def persist_snapshot(db: Session, product: Product, *, trigger: str) -> ProductRiskSnapshot:
    payload = compute_product_risk(db, product)
    snapshot = ProductRiskSnapshot(
        organisation_id=product.organisation_id,
        product_id=product.id,
        score=payload["score"],
        band=RiskBand(payload["band"]),
        factors={
            "weights": payload["weights"],
            "thresholds": payload["thresholds"],
            "counts": payload["counts"],
            "model": payload["model"],
        },
        explanation=payload["explanation"],
        recommendations=payload["recommendations"],
        vulnerability_count=payload["counts"]["findings"],
        kev_count=payload["counts"]["kev"],
        critical_count=payload["counts"]["critical"],
        unresolved_assessments=payload["counts"]["unresolved_assessments"],
        trigger=trigger,
        computed_at=datetime.now(UTC),
    )
    db.add(snapshot)
    db.flush()
    return snapshot


def risk_trend(db: Session, product: Product, *, limit: int = 30) -> list[dict[str, Any]]:
    rows = db.execute(
        select(ProductRiskSnapshot)
        .where(
            ProductRiskSnapshot.organisation_id == product.organisation_id,
            ProductRiskSnapshot.product_id == product.id,
        )
        .order_by(ProductRiskSnapshot.computed_at.desc())
        .limit(limit)
    ).scalars().all()
    return [
        {
            "score": row.score,
            "band": row.band.value,
            "trigger": row.trigger,
            "vulnerabilities": row.vulnerability_count,
            "kev": row.kev_count,
            "critical": row.critical_count,
            "computed_at": row.computed_at.isoformat(),
        }
        for row in reversed(rows)
    ]


def risk_level_for_severity(severity: Severity) -> RiskBand:
    return {
        Severity.CRITICAL: RiskBand.CRITICAL,
        Severity.HIGH: RiskBand.HIGH,
        Severity.MEDIUM: RiskBand.MEDIUM,
        Severity.LOW: RiskBand.LOW,
    }.get(severity, RiskBand.INFO)


def component_importance(db: Session, product: Product) -> list[dict[str, Any]]:
    """Rank components by how many open findings they carry."""
    rows = db.execute(
        select(
            SBOMComponent.name,
            SBOMComponent.version,
            SBOMComponent.purl,
            func.count(ProductVulnerability.id).label("findings"),
        )
        .join(ProductVulnerability, ProductVulnerability.component_id == SBOMComponent.id)
        .where(
            ProductVulnerability.organisation_id == product.organisation_id,
            ProductVulnerability.product_id == product.id,
            ProductVulnerability.status != "resolved",
        )
        .group_by(SBOMComponent.name, SBOMComponent.version, SBOMComponent.purl)
        .order_by(func.count(ProductVulnerability.id).desc())
        .limit(20)
    ).all()
    return [
        {"name": name, "version": version, "purl": purl, "findings": count}
        for name, version, purl, count in rows
    ]
