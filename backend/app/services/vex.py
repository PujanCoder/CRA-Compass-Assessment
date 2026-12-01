"""VEX statement generation and validation (CycloneDX and CSAF)."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from app.core.errors import ValidationAppError
from app.models.enums import VEXFormat, VEXStatus
from app.models.product import Product, SBOMComponent
from app.models.security import VEXStatement, Vulnerability

# CycloneDX impact-analysis states, which are not the same vocabulary as our statuses.
CYCLONEDX_STATE = {
    VEXStatus.NOT_AFFECTED: "not_affected",
    VEXStatus.AFFECTED: "exploitable",
    VEXStatus.FIXED: "resolved",
    VEXStatus.UNDER_INVESTIGATION: "in_triage",
}

# CycloneDX 1.5 impact-analysis justification vocabulary.
JUSTIFICATIONS = {
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
}

CSAF_STATUS_KEY = {
    VEXStatus.NOT_AFFECTED: "known_not_affected",
    VEXStatus.AFFECTED: "known_affected",
    VEXStatus.FIXED: "fixed",
    VEXStatus.UNDER_INVESTIGATION: "under_investigation",
}


def build_cyclonedx_vex(
    *,
    statement: VEXStatement,
    product: Product,
    vulnerability: Vulnerability,
    component: SBOMComponent | None,
    serial_number: str | None = None,
) -> dict[str, Any]:
    analysis: dict[str, Any] = {
        "state": CYCLONEDX_STATE[statement.status],
        "detail": statement.impact_statement or statement.action_statement or "",
    }
    if statement.status is VEXStatus.NOT_AFFECTED:
        if statement.justification not in JUSTIFICATIONS:
            raise ValidationAppError(
                "A not_affected VEX statement requires a valid justification code",
                details={"allowed": sorted(JUSTIFICATIONS)},
            )
        analysis["justification"] = statement.justification
    if statement.action_statement:
        analysis["response"] = ["will_not_fix"] if statement.status is VEXStatus.NOT_AFFECTED else ["update"]

    affects: list[dict[str, Any]] = []
    ref = (component.purl if component and component.purl else None) or f"product-{product.id}"
    entry: dict[str, Any] = {"ref": ref}
    if component is not None:
        entry["versions"] = [
            {"version": component.version or "unknown", "status": "affected" if statement.status is not VEXStatus.NOT_AFFECTED else "unaffected"}
        ]
    affects.append(entry)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial_number or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "tools": {"components": [{"type": "application", "name": "CRA Compass", "version": "1.0.0"}]},
            "component": {
                "type": "application",
                "bom-ref": f"product-{product.id}",
                "name": product.name,
                "version": product.version,
            },
            "supplier": {"name": product.manufacturer or "Unknown"},
        },
        "vulnerabilities": [
            {
                "bom-ref": f"vuln-{vulnerability.id}",
                "id": vulnerability.cve_id or vulnerability.canonical_id,
                "source": {"name": vulnerability.primary_source or "CRA Compass"},
                "description": vulnerability.summary or "",
                "analysis": analysis,
                "affects": affects,
            }
        ],
    }


def build_csaf_vex(
    *,
    statement: VEXStatement,
    product: Product,
    vulnerability: Vulnerability,
    component: SBOMComponent | None,
) -> dict[str, Any]:
    product_id = f"CSAFPID-{str(product.id)[:8]}"
    document: dict[str, Any] = {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "publisher": {
                "category": "vendor",
                "name": product.manufacturer or "Unknown",
                "namespace": "https://cra-compass.local",
            },
            "title": f"VEX for {product.name} - {vulnerability.cve_id or vulnerability.canonical_id}",
            "tracking": {
                "current_release_date": datetime.now(UTC).isoformat(),
                "id": f"CRA-COMPASS-{statement.id}",
                "initial_release_date": statement.created_at.isoformat()
                if statement.created_at
                else datetime.now(UTC).isoformat(),
                "revision_history": [
                    {
                        "date": datetime.now(UTC).isoformat(),
                        "number": statement.version or "1",
                        "summary": "VEX statement issued by CRA Compass",
                    }
                ],
                "status": "final",
                "version": statement.version or "1",
            },
        },
        "product_tree": {
            "branches": [
                {
                    "category": "vendor",
                    "name": product.manufacturer or "Unknown",
                    "branches": [
                        {
                            "category": "product_name",
                            "name": product.name,
                            "branches": [
                                {
                                    "category": "product_version",
                                    "name": product.version,
                                    "product": {
                                        "name": product.name,
                                        "product_id": product_id,
                                        "version": product.version,
                                    },
                                }
                            ],
                        }
                    ],
                }
            ]
        },
        "vulnerabilities": [
            {
                "cve": vulnerability.cve_id or vulnerability.canonical_id,
                "notes": [
                    {
                        "category": "description",
                        "text": statement.impact_statement or vulnerability.summary or "",
                        "title": "Impact",
                    }
                ],
                "product_status": {CSAF_STATUS_KEY[statement.status]: [product_id]},
                "remediations": [
                    {
                        "category": "vendor_fix" if statement.status is VEXStatus.FIXED else "mitigation",
                        "details": statement.action_statement or statement.impact_statement or "",
                        "product_ids": [product_id],
                    }
                ],
            }
        ],
    }
    if component is not None and component.purl:
        document["vulnerabilities"][0]["notes"].append(
            {"category": "other", "text": f"Component: {component.purl}", "title": "Component"}
        )
    return document


def build_document(
    *,
    statement: VEXStatement,
    product: Product,
    vulnerability: Vulnerability,
    component: SBOMComponent | None,
    output_format: VEXFormat | None = None,
) -> dict[str, Any]:
    if (output_format or statement.output_format) is VEXFormat.CSAF:
        return build_csaf_vex(
            statement=statement, product=product, vulnerability=vulnerability, component=component
        )
    return build_cyclonedx_vex(
        statement=statement, product=product, vulnerability=vulnerability, component=component
    )


def validate_document(document: dict[str, Any], output_format: VEXFormat) -> tuple[bool, str | None]:
    """Validate against the official CycloneDX schema, or structurally for CSAF."""
    if output_format is VEXFormat.CYCLONEDX:
        validator = JsonStrictValidator(SchemaVersion.V1_5)
        error = validator.validate_str(json.dumps(document))
        if error is not None:
            return False, str(error)[:1000]
        return True, None

    problems: list[str] = []
    doc = document.get("document") or {}
    if doc.get("category") != "csaf_vex":
        problems.append("document.category must be csaf_vex")
    if doc.get("csaf_version") != "2.0":
        problems.append("document.csaf_version must be 2.0")
    if not (doc.get("tracking") or {}).get("id"):
        problems.append("document.tracking.id is required")
    if not document.get("product_tree"):
        problems.append("product_tree is required")
    for vulnerability in document.get("vulnerabilities") or []:
        if not vulnerability.get("product_status"):
            problems.append("each vulnerability requires product_status")
    if problems:
        return False, "; ".join(problems)
    return True, None
