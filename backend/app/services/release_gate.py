"""Security release gate.

Evaluates a product version against an organisation-defined policy and returns
a decision with the reason for every check.  The gate is an assessment and
approval workflow: it never deploys, releases or modifies anything, and it
cannot approve itself — approval requires a human holding ``report:approve``.

Policy thresholds are operational choices made by the organisation.  A blocked
release is not a legal finding; an approved release is not a declaration of
conformity.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.compliance import (
    ComplianceMapping,
    ComplianceRequirement,
    ProductCraProfile,
    ReleasePolicy,
)
from app.models.enums import (
    ComplianceStatus,
    ReleaseCheckStatus,
    ReleaseStatus,
    RemediationStatus,
    ReviewStatus,
    Severity,
)
from app.models.intelligence import RemediationTask
from app.models.product import Product, SBOM
from app.models.security import ProductVulnerability, Vulnerability

DISCLAIMER = (
    "The release gate is an internal engineering control configured by the organisation. "
    "It is not a conformity assessment under Regulation (EU) 2024/2847 and does not replace "
    "the Article 32 procedures."
)

CLOSED_TASK_STATES = {
    RemediationStatus.RESOLVED,
    RemediationStatus.VERIFIED,
    RemediationStatus.WITHDRAWN,
    RemediationStatus.ACCEPTED_RISK,
}


def default_policy(organisation_id: uuid.UUID) -> ReleasePolicy:
    """Policy used when an organisation has not configured one.

    Deliberately conservative: an SBOM must exist and be scanned, and no known
    exploited finding may be open.  Critical/high counts are reported but not
    blocking, because thresholds are the organisation's decision.
    """
    return ReleasePolicy(
        organisation_id=organisation_id,
        name="Default release policy",
        description="Created automatically on first use; edit or replace it as needed.",
        is_default=True,
        require_sbom=True,
        require_scanned_sbom=True,
        max_critical=1000,
        max_high=1000,
        max_kev=0,
        min_requirement_coverage=0,
        require_no_overdue_remediation=False,
        require_reviewer_approval=True,
    )


def _check(
    key: str,
    label: str,
    status: ReleaseCheckStatus,
    detail: str,
    citation: str | None = None,
) -> dict[str, Any]:
    return {
        "key": key,
        "label": label,
        "status": status.value,
        "detail": detail,
        "citation": citation,
    }


def _coverage(db: Session, organisation_id: uuid.UUID, product_id: uuid.UUID) -> tuple[int, int]:
    rows = db.execute(
        select(ComplianceMapping, ComplianceRequirement)
        .join(ComplianceRequirement, ComplianceRequirement.id == ComplianceMapping.requirement_id)
        .where(
            ComplianceMapping.organisation_id == organisation_id,
            ComplianceMapping.product_id == product_id,
        )
    ).all()
    total = len(rows)
    if not total:
        return 0, 0
    covered = sum(
        1
        for mapping, _ in rows
        if mapping.evidence_ids
        and mapping.status
        not in {
            ComplianceStatus.NOT_ASSESSED,
            ComplianceStatus.NON_COMPLIANT,
            ComplianceStatus.NOT_APPLICABLE,
        }
    )
    return covered, total


def evaluate(
    db: Session,
    *,
    organisation_id: uuid.UUID,
    product: Product,
    product_version: str,
    policy: ReleasePolicy,
    accepted_risks: list[dict] | None = None,
) -> dict[str, Any]:
    """Run every check and return the decision, checks and metrics."""
    checks: list[dict[str, Any]] = []

    sboms = list(
        db.scalars(
            select(SBOM)
            .where(SBOM.organisation_id == organisation_id, SBOM.product_id == product.id)
            .order_by(SBOM.created_at.desc())
        )
    )
    latest = sboms[0] if sboms else None

    if policy.require_sbom:
        checks.append(
            _check(
                "sbom_present",
                "Software bill of materials available",
                ReleaseCheckStatus.PASS if sboms else ReleaseCheckStatus.FAIL,
                f"{len(sboms)} SBOM document(s) recorded for this product."
                if sboms
                else "No SBOM has been uploaded or generated for this product.",
                "Annex I, Part II(1) CRA — identify and document vulnerabilities and components, "
                "including by drawing up a software bill of materials",
            )
        )
    else:
        checks.append(
            _check("sbom_present", "Software bill of materials available", ReleaseCheckStatus.NOT_APPLICABLE, "Not required by this policy.")
        )

    if policy.require_scanned_sbom:
        scanned = latest is not None and latest.scanned_at is not None
        checks.append(
            _check(
                "sbom_scanned",
                "Vulnerability analysis completed",
                ReleaseCheckStatus.PASS if scanned else ReleaseCheckStatus.FAIL,
                "The newest SBOM was analysed against the vulnerability sources."
                if scanned
                else "The newest SBOM has not been analysed, so its findings are unknown.",
                "Annex I, Part II(3) CRA — apply effective and regular tests and reviews of the "
                "security of the product",
            )
        )
    else:
        checks.append(
            _check("sbom_scanned", "Vulnerability analysis completed", ReleaseCheckStatus.NOT_APPLICABLE, "Not required by this policy.")
        )

    open_findings = select(ProductVulnerability, Vulnerability).join(
        Vulnerability, Vulnerability.id == ProductVulnerability.vulnerability_id
    ).where(
        ProductVulnerability.organisation_id == organisation_id,
        ProductVulnerability.product_id == product.id,
        ProductVulnerability.status != "resolved",
    )
    rows = db.execute(open_findings).all()
    critical = sum(1 for _, v in rows if v.severity is Severity.CRITICAL)
    high = sum(1 for _, v in rows if v.severity is Severity.HIGH)
    kev = sum(1 for _, v in rows if v.is_known_exploited)

    checks.append(
        _check(
            "critical_findings",
            "Open critical findings within policy",
            ReleaseCheckStatus.PASS if critical <= policy.max_critical else ReleaseCheckStatus.FAIL,
            f"{critical} open critical finding(s); policy allows {policy.max_critical}.",
            "Annex I, Part II(2) CRA — address and remediate vulnerabilities without delay",
        )
    )
    checks.append(
        _check(
            "high_findings",
            "Open high findings within policy",
            ReleaseCheckStatus.PASS if high <= policy.max_high else ReleaseCheckStatus.FAIL,
            f"{high} open high finding(s); policy allows {policy.max_high}.",
            "Annex I, Part II(2) CRA — address and remediate vulnerabilities without delay",
        )
    )
    checks.append(
        _check(
            "kev_findings",
            "Known exploited findings within policy",
            ReleaseCheckStatus.PASS if kev <= policy.max_kev else ReleaseCheckStatus.FAIL,
            f"{kev} open finding(s) listed in the CISA KEV catalogue; policy allows {policy.max_kev}.",
            "Annex I, Part II(2) CRA — address and remediate vulnerabilities without delay",
        )
    )

    overdue = 0
    if policy.require_no_overdue_remediation:
        now = datetime.now(UTC)
        overdue = (
            db.scalar(
                select(func.count())
                .select_from(RemediationTask)
                .where(
                    RemediationTask.organisation_id == organisation_id,
                    RemediationTask.product_id == product.id,
                    RemediationTask.status.not_in(list(CLOSED_TASK_STATES)),
                    RemediationTask.due_date.is_not(None),
                    RemediationTask.due_date < now,
                )
            )
            or 0
        )
        checks.append(
            _check(
                "overdue_remediation",
                "No overdue remediation tasks",
                ReleaseCheckStatus.PASS if overdue == 0 else ReleaseCheckStatus.FAIL,
                f"{overdue} remediation task(s) past their due date.",
            )
        )
    else:
        checks.append(
            _check("overdue_remediation", "No overdue remediation tasks", ReleaseCheckStatus.NOT_APPLICABLE, "Not required by this policy.")
        )

    covered, total = _coverage(db, organisation_id, product.id)
    coverage_pct = round(covered / total * 100) if total else 0
    if policy.min_requirement_coverage <= 0:
        coverage_status = ReleaseCheckStatus.NOT_APPLICABLE
        coverage_detail = "No minimum CRA requirement coverage configured."
    elif total == 0:
        coverage_status = ReleaseCheckStatus.FAIL
        coverage_detail = "No CRA requirement assessment exists for this product."
    elif coverage_pct >= policy.min_requirement_coverage:
        coverage_status = ReleaseCheckStatus.PASS
        coverage_detail = (
            f"{coverage_pct}% of requirements carry evidence; policy requires "
            f"{policy.min_requirement_coverage}%."
        )
    else:
        coverage_status = ReleaseCheckStatus.FAIL
        coverage_detail = (
            f"{coverage_pct}% of requirements carry evidence; policy requires "
            f"{policy.min_requirement_coverage}%."
        )
    checks.append(
        _check(
            "cra_coverage",
            "CRA requirement coverage",
            coverage_status,
            coverage_detail,
            "Article 31 and Annex VII CRA — technical documentation including the vulnerability "
            "handling processes",
        )
    )

    if policy.require_reviewer_approval:
        profile = db.scalar(
            select(ProductCraProfile).where(
                ProductCraProfile.organisation_id == organisation_id,
                ProductCraProfile.product_id == product.id,
                ProductCraProfile.is_current.is_(True),
            )
        )
        if profile is None:
            reviewer_status = ReleaseCheckStatus.WARN
            reviewer_detail = (
                "No CRA applicability screening is recorded for this product, so nobody has "
                "confirmed its classification."
            )
        elif profile.review_status is ReviewStatus.APPROVED:
            reviewer_status = ReleaseCheckStatus.PASS
            approved_on = (
                f" on {profile.reviewed_at:%Y-%m-%d}" if profile.reviewed_at is not None else ""
            )
            reviewer_detail = (
                f"The CRA applicability screening (version {profile.version}) was approved"
                f"{approved_on}."
            )
        else:
            reviewer_status = ReleaseCheckStatus.WARN
            reviewer_detail = (
                f"The CRA applicability screening (version {profile.version}) is "
                f"{profile.review_status.value.replace('_', ' ')}; a human with the "
                "report:approve permission must confirm it."
            )
        checks.append(
            _check(
                "reviewer_approval",
                "CRA screening approved by a reviewer",
                reviewer_status,
                reviewer_detail,
            )
        )
    else:
        checks.append(
            _check("reviewer_approval", "CRA screening approved by a reviewer", ReleaseCheckStatus.NOT_APPLICABLE, "Not required by this policy.")
        )

    failures = [c for c in checks if c["status"] == ReleaseCheckStatus.FAIL.value]
    warnings = [c for c in checks if c["status"] == ReleaseCheckStatus.WARN.value]

    decision: ReleaseStatus
    if failures:
        decision = ReleaseStatus.BLOCKED
        summary = (
            f"Release blocked by {len(failures)} check(s): "
            + ", ".join(c["label"] for c in failures)
            + "."
        )
    elif warnings and accepted_risks:
        decision = ReleaseStatus.READY_WITH_ACCEPTED_RISKS
        summary = (
            "Every blocking check passed. "
            f"{len(warnings)} check(s) need attention and {len(accepted_risks)} accepted risk(s) were recorded."
        )
    elif warnings:
        decision = ReleaseStatus.READY
        summary = (
            "Every blocking check passed. "
            f"{len(warnings)} check(s) still need attention before the release is approved."
        )
    else:
        decision = ReleaseStatus.READY
        summary = "Every check passed."

    metrics = {
        "sbom_count": len(sboms),
        "latest_sbom_id": str(latest.id) if latest else None,
        "latest_sbom_scanned_at": latest.scanned_at.isoformat() if latest and latest.scanned_at else None,
        "open_findings": len(rows),
        "critical": critical,
        "high": high,
        "kev": kev,
        "overdue_remediation": overdue,
        "requirement_coverage_pct": coverage_pct,
        "requirements_covered": covered,
        "requirements_total": total,
    }
    return {
        "status": decision,
        "checks": checks,
        "summary": summary,
        "metrics": metrics,
    }


def summarise_for_display(checks: list[dict[str, Any]]) -> dict[str, int]:
    counts = {status.value: 0 for status in ReleaseCheckStatus}
    for check in checks:
        counts[check["status"]] = counts.get(check["status"], 0) + 1
    return counts
