"""Optional security assistant with a deterministic, evidence-first core.

The assistant answers from records this platform actually holds: it queries the
database, quotes the numbers it finds, and lists the record identifiers it used.
When ``OLLAMA_ENABLED`` is set it may rewrite the answer through a local model,
but the grounding list is produced before the model is called and is returned
unchanged.  No paid API is used, and with AI disabled every answer still works.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import get_logger
from app.models.compliance import ComplianceMapping, ComplianceRequirement, SecurityIncident
from app.models.enums import IncidentStatus
from app.models.product import Product, SBOM, SBOMComponent
from app.models.security import ProductVulnerability, Vulnerability
from app.services.incidents import compute_deadlines
from app.services.risk import compute_product_risk

logger = get_logger(__name__)

CVE_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9-]{10,})\b", re.IGNORECASE)

DISCLAIMER = (
    "Answers are generated from records stored in this workspace. They are not legal advice "
    "and do not replace an analyst's review of the cited evidence."
)


def _product(db: Session, organisation_id: uuid.UUID, product_id: uuid.UUID | None) -> Product | None:
    if product_id is None:
        return None
    return db.execute(
        select(Product).where(
            Product.organisation_id == organisation_id, Product.id == product_id
        )
    ).scalar_one_or_none()


def _finding(db: Session, organisation_id: uuid.UUID, identifier: str, product_id: uuid.UUID | None):
    query = (
        select(Vulnerability, ProductVulnerability, Product)
        .join(ProductVulnerability, ProductVulnerability.vulnerability_id == Vulnerability.id)
        .join(Product, Product.id == ProductVulnerability.product_id)
        .where(
            ProductVulnerability.organisation_id == organisation_id,
            (Vulnerability.canonical_id == identifier.upper())
            | (Vulnerability.cve_id == identifier.upper()),
        )
    )
    if product_id is not None:
        query = query.where(Product.id == product_id)
    return db.execute(query).first()


def _explain_vulnerability(db: Session, organisation_id: uuid.UUID, identifier: str, product_id: uuid.UUID | None) -> dict[str, Any]:
    row = _finding(db, organisation_id, identifier, product_id)
    if row is None:
        return {
            "answer": f"No record of {identifier} in this organisation. Nothing is fabricated; run a "
            "vulnerability sync for the relevant product first.",
            "grounding": [],
        }
    vulnerability, association, product = row
    lines = [
        f"{vulnerability.canonical_id}: {vulnerability.summary or 'no summary published'}",
        f"Severity {vulnerability.severity.value}"
        + (f", CVSS {vulnerability.cvss_score}" if vulnerability.cvss_score is not None else ", no CVSS score"),
        f"Known exploited (CISA KEV): {'yes' if vulnerability.is_known_exploited else 'no'}",
        f"EPSS: {vulnerability.epss_score if vulnerability.epss_score is not None else 'not cached'}",
        f"Affects {product.name} through component {association.installed_version or 'unknown version'}"
        + (f"; fixed in {association.fixed_version}" if association.fixed_version else "; no fixed version recorded"),
    ]
    if vulnerability.details:
        lines.append(vulnerability.details[:800])
    return {
        "answer": "\n".join(lines),
        "grounding": [
            {"type": "vulnerability", "id": str(vulnerability.id), "canonical_id": vulnerability.canonical_id},
            {"type": "product_vulnerability", "id": str(association.id), "product": product.name},
            *[
                {"type": "reference", "url": ref.get("url")}
                for ref in (vulnerability.references or [])[:3]
                if ref.get("url")
            ],
        ],
    }


def _explain_risk(db: Session, product: Product) -> dict[str, Any]:
    payload = compute_product_risk(db, product, top_n=5)
    lines = [
        f"{product.name} scores {payload['score']:.1f}/100 ({payload['band']}).",
        *payload["explanation"][:3],
        "Top findings:",
        *[
            f"- {finding['canonical_id']} scores {finding['score']:.1f} ({finding['band']})"
            for finding in payload["findings"][:5]
        ],
        "Recommended actions:",
        *[f"- {action}" for action in payload["recommendations"][:4]],
        "This is the CRA Compass contextual priority model, not CVSS and not EPSS.",
    ]
    return {
        "answer": "\n".join(lines),
        "grounding": [
            {"type": "product", "id": str(product.id), "name": product.name},
            {"type": "risk_model", "model": payload["model"], "score": payload["score"]},
        ],
    }


def _explain_compliance(db: Session, organisation_id: uuid.UUID, product_id: uuid.UUID | None) -> dict[str, Any]:
    query = (
        select(ComplianceMapping, ComplianceRequirement)
        .join(ComplianceRequirement, ComplianceRequirement.id == ComplianceMapping.requirement_id)
        .where(ComplianceMapping.organisation_id == organisation_id)
    )
    if product_id is not None:
        query = query.where(ComplianceMapping.product_id == product_id)
    rows = db.execute(query).all()
    if not rows:
        return {"answer": "No CRA mappings exist for this scope yet.", "grounding": []}
    by_status: dict[str, int] = {}
    gaps = []
    for mapping, requirement in rows:
        by_status[mapping.status.value] = by_status.get(mapping.status.value, 0) + 1
        if mapping.status.value in {"not_assessed", "non_compliant", "partially_compliant"}:
            gaps.append(f"- {requirement.reference}: {requirement.title} ({mapping.status.value})")
    lines = [
        f"{len(rows)} CRA requirement mappings in scope.",
        *[f"- {status}: {count}" for status, count in sorted(by_status.items())],
        "Largest gaps:",
        *gaps[:10],
        "Status reflects what this workspace has recorded; it is not a certification.",
    ]
    return {
        "answer": "\n".join(lines),
        "grounding": [
            {"type": "compliance_mapping", "id": str(mapping.id), "requirement": requirement.reference}
            for mapping, requirement in rows[:10]
        ],
    }


def _explain_sbom(db: Session, product: Product) -> dict[str, Any]:
    sbom = db.execute(
        select(SBOM)
        .where(SBOM.organisation_id == product.organisation_id, SBOM.product_id == product.id)
        .order_by(SBOM.created_at.desc())
    ).scalars().first()
    if sbom is None:
        return {"answer": f"{product.name} has no SBOM yet.", "grounding": []}
    counts = db.execute(
        select(SBOMComponent.ecosystem, func.count())
        .where(SBOMComponent.sbom_id == sbom.id)
        .group_by(SBOMComponent.ecosystem)
    ).all()
    components = db.execute(
        select(SBOMComponent).where(SBOMComponent.sbom_id == sbom.id)
    ).scalars().all()
    unlicensed = sum(1 for component in components if not component.licenses)
    lines = [
        f"Newest SBOM for {product.name}: {sbom.component_count} components, format {sbom.format.value}, "
        f"imported {sbom.created_at.date().isoformat()}.",
        "Ecosystems: " + ", ".join(f"{ecosystem or 'unknown'}={count}" for ecosystem, count in counts),
    ]
    if unlicensed:
        lines.append(f"{unlicensed} component(s) have no licence recorded.")
    return {
        "answer": "\n".join(lines),
        "grounding": [{"type": "sbom", "id": str(sbom.id), "components": sbom.component_count}],
    }


def _explain_incidents(db: Session, organisation_id: uuid.UUID) -> dict[str, Any]:
    incidents = db.execute(
        select(SecurityIncident)
        .where(
            SecurityIncident.organisation_id == organisation_id,
            SecurityIncident.status != IncidentStatus.CLOSED,
        )
        .order_by(SecurityIncident.created_at.desc())
        .limit(10)
    ).scalars().all()
    if not incidents:
        return {"answer": "No open incidents are recorded.", "grounding": []}
    lines = [f"{len(incidents)} open incident(s):"]
    for incident in incidents:
        deadlines = [item for item in compute_deadlines(incident) if item.due_at is not None]
        next_due = min(deadlines, key=lambda item: item.due_at or datetime.max.replace(tzinfo=UTC)) if deadlines else None
        lines.append(
            f"- {incident.reference}: {incident.title} (status {incident.status.value}"
            + (
                f", next deadline {next_due.stage} at {next_due.due_at.isoformat()}"
                if next_due is not None and next_due.due_at is not None
                else ""
            )
            + ")"
        )
    return {
        "answer": "\n".join(lines),
        "grounding": [{"type": "incident", "id": str(item.id), "reference": item.reference} for item in incidents],
    }


def _product_overview(db: Session, product: Product) -> dict[str, Any]:
    risk = compute_product_risk(db, product, top_n=3)
    open_findings = db.execute(
        select(func.count())
        .select_from(ProductVulnerability)
        .where(
            ProductVulnerability.organisation_id == product.organisation_id,
            ProductVulnerability.product_id == product.id,
            ProductVulnerability.status != "resolved",
        )
    ).scalar_one()
    kev = db.execute(
        select(func.count())
        .select_from(ProductVulnerability)
        .join(Vulnerability, Vulnerability.id == ProductVulnerability.vulnerability_id)
        .where(
            ProductVulnerability.organisation_id == product.organisation_id,
            ProductVulnerability.product_id == product.id,
            Vulnerability.is_known_exploited.is_(True),
        )
    ).scalar_one()
    return {
        "answer": "\n".join(
            [
                f"{product.name} {product.version} — criticality {product.criticality.value}, "
                f"{'internet-exposed' if product.internet_exposed else 'not internet-exposed'}.",
                f"Risk {risk['score']:.1f}/100 ({risk['band']}); {open_findings} open finding(s), {kev} KEV.",
                *[f"- {item['canonical_id']} ({item['band']}, score {item['score']:.1f})" for item in risk["findings"]],
            ]
        ),
        "grounding": [{"type": "product", "id": str(product.id), "name": product.name}],
    }


def _capabilities() -> dict[str, Any]:
    return {
        "answer": (
            "I can explain a specific CVE or advisory in your workspace, explain why a product has "
            "its risk score, summarise an SBOM, list CRA compliance gaps, and list open incidents. "
            "Ask about a CVE identifier, a product name, 'risk', 'SBOM', 'compliance' or 'incidents'."
        ),
        "grounding": [],
    }


def _detect_product(db: Session, organisation_id: uuid.UUID, question: str) -> Product | None:
    products = db.execute(
        select(Product).where(Product.organisation_id == organisation_id).limit(100)
    ).scalars().all()
    lowered = question.lower()
    best: Product | None = None
    for item in products:
        if item.name.lower() not in lowered:
            continue
        if best is None or len(item.name) > len(best.name):
            best = item
    return best


def _maybe_rewrite(question: str, answer: str) -> tuple[str, str]:
    """Optionally rewrite through a local Ollama model; never invents facts."""
    if not settings.ollama_enabled:
        return answer, "rules"
    prompt = (
        "You are a security analyst assistant. Rewrite the answer below for clarity. "
        "Use only the facts in the answer. Do not add vulnerabilities, scores or dates. "
        "Keep record identifiers.\n\nQUESTION: " + question + "\n\nANSWER:\n" + answer
    )
    try:
        response = httpx.post(
            f"{settings.ollama_url.rstrip('/')}/api/generate",
            json={"model": settings.ollama_model, "prompt": prompt, "stream": False},
            timeout=60.0,
        )
        response.raise_for_status()
        payload = response.json()
        text = (payload.get("response") or "").strip()
        if not text:
            return answer, "rules"
        return text, f"ollama:{settings.ollama_model}"
    except Exception as exc:  # noqa: BLE001 - the deterministic answer is the fallback
        logger.warning("assistant_llm_unavailable", extra={"extra_data": {"error": str(exc)[:200]}})
        return answer, "rules"


def ask(
    db: Session,
    *,
    organisation_id: uuid.UUID,
    question: str,
    product_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    question = question.strip()
    product = _product(db, organisation_id, product_id) or _detect_product(db, organisation_id, question)
    lowered = question.lower()
    identifier = CVE_RE.search(question)

    if identifier:
        result = _explain_vulnerability(db, organisation_id, identifier.group(0), product_id)
    elif product is not None and any(word in lowered for word in ("risk", "priority", "score", "why")):
        result = _explain_risk(db, product)
    elif any(word in lowered for word in ("cra", "compliance", "requirement", "article", "annex")):
        result = _explain_compliance(db, organisation_id, product.id if product else None)
    elif any(word in lowered for word in ("incident", "report", "deadline")):
        result = _explain_incidents(db, organisation_id)
    elif any(word in lowered for word in ("sbom", "component", "dependenc", "licen")):
        result = _explain_sbom(db, product) if product else _capabilities()
    elif product is not None:
        result = _product_overview(db, product)
    else:
        result = _capabilities()

    answer, generated_by = _maybe_rewrite(question, result["answer"])
    return {
        "answer": answer,
        "grounding": result["grounding"],
        "generated_by": generated_by,
        "ai_enabled": settings.ollama_enabled,
        "disclaimer": DISCLAIMER,
        "question": question,
    }
