"""Deterministic exploitability assessment engine (no LLM required).

A scanner match is not an exploitable vulnerability.  This module encodes the
rule set that turns presence + version-range evidence + reachability evidence +
VEX statements into an explicit, reviewable assessment with a confidence
level.  Unknown reachability is never silently downgraded to "not affected".
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.enums import (
    AssessmentStatus,
    Confidence,
    ReachabilityLevel,
    ReviewStatus,
    VEXStatus,
)
from app.models.product import SBOMComponent
from app.models.security import (
    ExploitabilityAssessment,
    ProductVulnerability,
    VEXStatement,
    Vulnerability,
)

RULESET_VERSION = "deterministic-rules-v1"


@dataclass(slots=True)
class AssessmentDraft:
    status: AssessmentStatus
    confidence: Confidence
    reachability: ReachabilityLevel
    reasoning: str
    factors: dict[str, Any] = field(default_factory=dict)
    source_refs: list[dict[str, Any]] = field(default_factory=list)


def evaluate(
    *,
    vulnerability: Vulnerability,
    component_present: bool,
    installed_version: str | None,
    is_direct: bool,
    matched_range: str | None,
    fixed_version: str | None,
    vex: VEXStatement | None = None,
    source_confirmed_affected: bool = False,
) -> AssessmentDraft:
    statements: list[str] = []
    factors: dict[str, Any] = {
        "ruleset": RULESET_VERSION,
        "component_present": component_present,
        "installed_version": installed_version,
        "is_direct_dependency": is_direct,
        "matched_range": matched_range,
        "fixed_version_available": bool(fixed_version),
        "known_exploited": vulnerability.is_known_exploited,
        "epss_score": vulnerability.epss_score,
        "cvss_score": vulnerability.cvss_score,
        "vex_present": vex is not None,
    }
    source_refs = [
        {"source": source, "url": ref.get("url")}
        for source in vulnerability.data_sources
        for ref in vulnerability.references[:2]
    ]

    if not component_present:
        return AssessmentDraft(
            AssessmentStatus.NOT_AFFECTED,
            Confidence.HIGH,
            ReachabilityLevel.NONE,
            "The vulnerable component is not present in the analysed SBOM.",
            factors,
            source_refs,
        )

    statements.append(f"Component is present in the SBOM with version {installed_version or 'unknown'}.")
    reachability = (
        ReachabilityLevel.DEPENDENCY_PRESENCE if is_direct else ReachabilityLevel.DEPENDENCY_PRESENCE
    )

    if not installed_version:
        statements.append(
            "The installed version is unknown, so version-range matching cannot be performed. "
            "This is not treated as safe."
        )
        factors["version_unknown"] = True
        return AssessmentDraft(
            AssessmentStatus.INSUFFICIENT_EVIDENCE,
            Confidence.UNKNOWN,
            ReachabilityLevel.UNKNOWN,
            " ".join(statements),
            factors,
            source_refs,
        )

    if matched_range is None:
        if source_confirmed_affected:
            # The source returned this record for the installed version, but the
            # local range evaluator could not reproduce the match (for example a
            # GIT range).  This is not evidence of safety.
            factors["range_not_reproduced_locally"] = True
            statements.append(
                "The vulnerability source returned this record for the installed version, but the "
                "local range evaluator could not reproduce the match. The finding is retained and "
                "treated as potentially affected rather than safe."
            )
            return AssessmentDraft(
                AssessmentStatus.POTENTIALLY_AFFECTED,
                Confidence.LOW,
                reachability,
                " ".join(statements),
                factors,
                source_refs,
            )
        statements.append(
            "No authoritative affected-version range matched the installed version."
        )
        return AssessmentDraft(
            AssessmentStatus.NOT_AFFECTED,
            Confidence.MEDIUM,
            reachability,
            " ".join(statements),
            factors,
            source_refs,
        )

    statements.append(f"The installed version matches the affected range: {matched_range}.")

    if vex is not None:
        factors["vex_status"] = vex.status.value
        statements.append(f"A VEX statement exists with status '{vex.status.value}'.")
        if vex.status is VEXStatus.NOT_AFFECTED:
            statements.append(
                "The manufacturer asserted not-affected; this assessment inherits the VEX decision "
                f"(justification: {vex.justification or 'not recorded'})."
            )
            return AssessmentDraft(
                AssessmentStatus.NOT_AFFECTED,
                Confidence.HIGH,
                ReachabilityLevel.MANUAL_ASSESSMENT,
                " ".join(statements),
                factors,
                source_refs,
            )
        if vex.status is VEXStatus.UNDER_INVESTIGATION:
            return AssessmentDraft(
                AssessmentStatus.UNDER_INVESTIGATION,
                Confidence.LOW,
                reachability,
                " ".join(statements),
                factors,
                source_refs,
            )

    if fixed_version:
        statements.append(f"A fixed version is published ({fixed_version}).")

    if vulnerability.is_known_exploited:
        statements.append(
            "The vulnerability is listed in the CISA KEV catalog, so exploitation has been observed "
            "in the wild against some products. It does not by itself prove exploitation of this product."
        )
    if vulnerability.epss_score is not None:
        statements.append(
            f"EPSS score is {vulnerability.epss_score:.4f} (percentile "
            f"{(vulnerability.epss_percentile or 0) * 100:.1f}%)."
        )

    statements.append(
        "The vulnerable code is present as a "
        + ("direct" if is_direct else "transitive")
        + " dependency. Static call-path or runtime evidence has not been collected, so reachability "
        "is limited to dependency presence and is not claimed beyond that."
    )
    if vulnerability.is_known_exploited:
        statements.append(
            "Confidence in the affected determination is high because the installed version sits in a "
            "range the source reports as affected and exploitation is documented, even though reachability "
            "inside this product remains unproven."
        )
        return AssessmentDraft(
            AssessmentStatus.POTENTIALLY_AFFECTED,
            Confidence.HIGH,
            reachability,
            " ".join(statements),
            factors,
            source_refs,
        )
    if is_direct:
        return AssessmentDraft(
            AssessmentStatus.POTENTIALLY_AFFECTED,
            Confidence.MEDIUM,
            reachability,
            " ".join(statements),
            factors,
            source_refs,
        )
    return AssessmentDraft(
        AssessmentStatus.POTENTIALLY_AFFECTED,
        Confidence.LOW,
        reachability,
        " ".join(statements),
        factors,
        source_refs,
    )


def upsert_auto_assessment(
    db: Session,
    *,
    organisation_id: uuid.UUID,
    product_vulnerability: ProductVulnerability,
    vulnerability: Vulnerability,
    component_present: bool,
    installed_version: str | None,
    is_direct: bool,
    fixed_version: str | None,
    actor_id: uuid.UUID | None = None,
    source_confirmed_affected: bool = True,
) -> ExploitabilityAssessment:
    """Create or refresh the deterministic assessment unless an analyst owns it."""
    # A component that reappears in a later SBOM is the same package, so the
    # assessment follows package identity rather than the per-upload row id.
    # Without this, every re-upload creates a second review item for one CVE.
    component = db.get(SBOMComponent, product_vulnerability.component_id)
    candidates = list(
        db.execute(
            select(ExploitabilityAssessment)
            .where(
                ExploitabilityAssessment.organisation_id == organisation_id,
                ExploitabilityAssessment.product_id == product_vulnerability.product_id,
                ExploitabilityAssessment.vulnerability_id == vulnerability.id,
            )
            .order_by(ExploitabilityAssessment.created_at.desc())
        ).scalars()
    )
    same_package = [
        item
        for item in candidates
        if item.component is not None
        and component is not None
        and (
            (item.component.purl and component.purl and item.component.purl == component.purl)
            or (
                item.component.name == component.name
                and item.component.version == component.version
            )
        )
    ]
    existing = same_package[0] if same_package else None

    if existing is not None and existing.review_status is not ReviewStatus.PENDING:
        return existing
    if existing is not None and not existing.factors.get("auto_generated", False):
        return existing

    for duplicate in same_package[1:]:
        if duplicate.factors.get("auto_generated", False) and duplicate.review_status is ReviewStatus.PENDING:
            db.delete(duplicate)

    vex = db.execute(
        select(VEXStatement)
        .where(
            VEXStatement.organisation_id == organisation_id,
            VEXStatement.product_id == product_vulnerability.product_id,
            VEXStatement.vulnerability_id == vulnerability.id,
        )
        .order_by(VEXStatement.created_at.desc())
    ).scalars().first()

    draft = evaluate(
        vulnerability=vulnerability,
        component_present=component_present,
        installed_version=installed_version,
        is_direct=is_direct,
        matched_range=product_vulnerability.matched_range,
        fixed_version=fixed_version,
        vex=vex,
        source_confirmed_affected=source_confirmed_affected,
    )
    draft.factors["auto_generated"] = True

    now = datetime.now(UTC)
    if existing is None:
        assessment = ExploitabilityAssessment(
            organisation_id=organisation_id,
            product_id=product_vulnerability.product_id,
            vulnerability_id=vulnerability.id,
            component_id=product_vulnerability.component_id,
            product_vulnerability_id=product_vulnerability.id,
            status=draft.status,
            confidence=draft.confidence,
            reachability=draft.reachability,
            reasoning=draft.reasoning,
            factors=draft.factors,
            source_refs=draft.source_refs,
            assessed_by_id=actor_id,
            assessed_at=now,
            review_status=ReviewStatus.PENDING,
        )
        db.add(assessment)
        db.flush()
        return assessment

    existing.component_id = product_vulnerability.component_id
    existing.product_vulnerability_id = product_vulnerability.id
    existing.status = draft.status
    existing.confidence = draft.confidence
    existing.reachability = draft.reachability
    existing.reasoning = draft.reasoning
    existing.factors = draft.factors
    existing.source_refs = draft.source_refs
    existing.assessed_at = now
    db.flush()
    return existing


PRIORITY_WEIGHTS = {"critical": 40, "high": 30, "medium": 20, "low": 10, "none": 1, "unknown": 5}


def priority_score(vulnerability: Vulnerability) -> float:
    """Rank findings for triage.  Explicitly a heuristic, not a risk score."""
    score = float(PRIORITY_WEIGHTS.get(vulnerability.severity.value, 5))
    if vulnerability.is_known_exploited:
        score += 35
    if vulnerability.epss_score is not None:
        score += vulnerability.epss_score * 25
    if vulnerability.cvss_score is not None:
        score += vulnerability.cvss_score
    return round(score, 2)
