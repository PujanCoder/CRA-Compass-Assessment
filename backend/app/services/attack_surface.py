"""Attack-surface inventory and dependency-path analysis.

Two different kinds of statement are produced and never mixed:

* **observed** - a component is in the SBOM, or a dependency edge exists in it.
* **hypothetical** - a path from a classified entry point to a component that
  carries an open finding, following observed dependency edges.  It is a
  hypothesis for an analyst to test, not a demonstrated attack path.

Component classification is a curated name table.  It is a heuristic, it is
labelled as one, and it never overrides evidence.
"""

from __future__ import annotations

import uuid
from collections import deque
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.enums import AttackSurfaceKind, Severity
from app.models.product import ComponentDependency, Product, SBOM, SBOMComponent
from app.models.security import ProductVulnerability, Vulnerability

CLASSIFICATION: dict[str, AttackSurfaceKind] = {
    # entry points: request handlers and servers
    "flask": AttackSurfaceKind.ENTRY_POINT,
    "fastapi": AttackSurfaceKind.ENTRY_POINT,
    "django": AttackSurfaceKind.ENTRY_POINT,
    "express": AttackSurfaceKind.ENTRY_POINT,
    "koa": AttackSurfaceKind.ENTRY_POINT,
    "nestjs": AttackSurfaceKind.ENTRY_POINT,
    "@nestjs/core": AttackSurfaceKind.ENTRY_POINT,
    "spring-boot": AttackSurfaceKind.ENTRY_POINT,
    "spring-webmvc": AttackSurfaceKind.ENTRY_POINT,
    "rails": AttackSurfaceKind.ENTRY_POINT,
    "laravel": AttackSurfaceKind.ENTRY_POINT,
    "next": AttackSurfaceKind.ENTRY_POINT,
    "uvicorn": AttackSurfaceKind.ENTRY_POINT,
    "gunicorn": AttackSurfaceKind.ENTRY_POINT,
    "nginx": AttackSurfaceKind.ENTRY_POINT,
    "apache2": AttackSurfaceKind.ENTRY_POINT,
    "httpd": AttackSurfaceKind.ENTRY_POINT,
    # data stores
    "psycopg2": AttackSurfaceKind.DATA_STORE,
    "psycopg": AttackSurfaceKind.DATA_STORE,
    "pymysql": AttackSurfaceKind.DATA_STORE,
    "mysqlclient": AttackSurfaceKind.DATA_STORE,
    "redis": AttackSurfaceKind.DATA_STORE,
    "pymongo": AttackSurfaceKind.DATA_STORE,
    "sqlalchemy": AttackSurfaceKind.DATA_STORE,
    "pg": AttackSurfaceKind.DATA_STORE,
    "mysql2": AttackSurfaceKind.DATA_STORE,
    "mongoose": AttackSurfaceKind.DATA_STORE,
    # brokers / external services
    "kombu": AttackSurfaceKind.EXTERNAL_SERVICE,
    "celery": AttackSurfaceKind.EXTERNAL_SERVICE,
    "amqplib": AttackSurfaceKind.EXTERNAL_SERVICE,
    "kafkajs": AttackSurfaceKind.EXTERNAL_SERVICE,
    "boto3": AttackSurfaceKind.EXTERNAL_SERVICE,
    "requests": AttackSurfaceKind.EXTERNAL_SERVICE,
    "httpx": AttackSurfaceKind.EXTERNAL_SERVICE,
    "axios": AttackSurfaceKind.EXTERNAL_SERVICE,
    "node-fetch": AttackSurfaceKind.EXTERNAL_SERVICE,
}


def classify(component: SBOMComponent) -> AttackSurfaceKind:
    name = (component.name or "").lower()
    for key, kind in CLASSIFICATION.items():
        if name == key or name.startswith(f"{key}-") or name.endswith(f"/{key}"):
            return kind
    component_type = (component.component_type or "").lower()
    if component_type in {"application", "container", "operating-system"}:
        return AttackSurfaceKind.SERVICE
    return AttackSurfaceKind.LIBRARY


def build_attack_surface(db: Session, product: Product) -> dict[str, Any]:
    sbom = db.execute(
        select(SBOM)
        .where(SBOM.organisation_id == product.organisation_id, SBOM.product_id == product.id)
        .order_by(SBOM.created_at.desc())
    ).scalars().first()
    if sbom is None:
        return {
            "product_id": str(product.id),
            "sbom_id": None,
            "entries": [],
            "paths": [],
            "note": "No SBOM uploaded yet, so there is no component inventory to analyse.",
        }

    components = list(
        db.execute(select(SBOMComponent).where(SBOMComponent.sbom_id == sbom.id)).scalars().all()
    )
    by_id = {component.id: component for component in components}
    edges = list(
        db.execute(select(ComponentDependency).where(ComponentDependency.sbom_id == sbom.id)).scalars().all()
    )
    children: dict[Any, list[Any]] = {}
    for edge in edges:
        if edge.from_component_id:
            children.setdefault(edge.from_component_id, []).append(edge.to_component_id)

    findings = db.execute(
        select(ProductVulnerability, Vulnerability)
        .join(Vulnerability, Vulnerability.id == ProductVulnerability.vulnerability_id)
        .where(
            ProductVulnerability.organisation_id == product.organisation_id,
            ProductVulnerability.product_id == product.id,
            ProductVulnerability.sbom_id == sbom.id,
            ProductVulnerability.status != "resolved",
        )
    ).all()
    findings_by_component: dict[Any, list[tuple[ProductVulnerability, Vulnerability]]] = {}
    for association, vulnerability in findings:
        findings_by_component.setdefault(association.component_id, []).append(
            (association, vulnerability)
        )

    entries: list[dict[str, Any]] = []
    for component in components:
        kind = classify(component)
        component_findings = findings_by_component.get(component.id, [])
        entries.append(
            {
                "component_id": str(component.id),
                "name": component.name,
                "version": component.version,
                "purl": component.purl,
                "ecosystem": component.ecosystem,
                "kind": kind.value,
                "is_direct": bool(component.metadata_extra.get("is_direct", True)),
                "findings": len(component_findings),
                "highest_severity": _highest(component_findings),
                "classification_basis": "curated name table (heuristic)",
            }
        )

    entry_points = [entry for entry in entries if entry["kind"] == AttackSurfaceKind.ENTRY_POINT.value]
    if not entry_points and product.internet_exposed:
        entry_points = [
            {
                "component_id": None,
                "name": f"{product.name} public interface",
                "kind": AttackSurfaceKind.ENTRY_POINT.value,
                "classification_basis": "declared by product exposure setting",
                "findings": 0,
                "highest_severity": None,
                "is_direct": True,
                "version": product.version,
                "purl": None,
                "ecosystem": None,
            }
        ]

    paths: list[dict[str, Any]] = []
    finding_components = set(findings_by_component)
    for entry in entry_points:
        if not entry["component_id"]:
            continue
        start = uuid.UUID(entry["component_id"])
        queue: deque[tuple[uuid.UUID, list[uuid.UUID]]] = deque([(start, [start])])
        seen: set[uuid.UUID] = {start}
        while queue and len(paths) < 200:
            current, path = queue.popleft()
            if len(path) > 6:
                continue
            for child in children.get(current, []):
                if child in seen:
                    continue
                seen.add(child)
                new_path = path + [child]
                if child in finding_components:
                    child_component = by_id.get(child)
                    if child_component is not None:
                        paths.append(
                            {
                                "path_type": "hypothetical",
                                "basis": "observed dependency edges + heuristic entry-point classification",
                                "entry": entry["name"],
                                "components": [
                                    by_id[node].name for node in new_path if node in by_id
                                ],
                                "terminal": child_component.name,
                                "findings": len(findings_by_component.get(child, [])),
                                "highest_severity": _highest(findings_by_component.get(child, [])),
                            }
                        )
                queue.append((child, new_path))

    critical_components = sorted(
        (
            entry
            for entry in entries
            if entry["findings"] and entry["highest_severity"] in {"critical", "high"}
        ),
        key=lambda item: item["findings"],
        reverse=True,
    )[:20]

    return {
        "product_id": str(product.id),
        "sbom_id": str(sbom.id),
        "internet_exposed": product.internet_exposed,
        "summary": {
            "components": len(entries),
            "entry_points": len(entry_points),
            "data_stores": sum(1 for entry in entries if entry["kind"] == "data_store"),
            "external_services": sum(1 for entry in entries if entry["kind"] == "external_service"),
            "components_with_findings": len(findings_by_component),
            "hypothetical_paths": len(paths),
        },
        "entry_points": entry_points,
        "critical_components": critical_components,
        "paths": paths[:50],
        "entries": sorted(entries, key=lambda item: item["findings"], reverse=True),
        "note": (
            "Entry points are classified from component names, not from runtime discovery. "
            "Paths follow SBOM dependency edges and are hypotheses, not demonstrated attacks."
        ),
    }


def _highest(findings: list[tuple[ProductVulnerability, Vulnerability]]) -> str | None:
    order = {
        Severity.CRITICAL: 4,
        Severity.HIGH: 3,
        Severity.MEDIUM: 2,
        Severity.LOW: 1,
        Severity.NONE: 0,
        Severity.UNKNOWN: 0,
    }
    if not findings:
        return None
    best = max(findings, key=lambda pair: order.get(pair[1].severity, 0))
    return best[1].severity.value
