"""SBOM version comparison and dependency graph projection.

Comparison is component-identity based (name + purl base), so a version bump is
reported as an upgrade rather than a remove plus an add.  Dependency edges are
compared by component identity too, which makes the delta readable when the
BOM refs change between generator runs.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.product import ComponentDependency, SBOM, SBOMComponent
from app.models.security import ProductVulnerability, Vulnerability
from app.services.versioning import compare_versions


def _component_map(components: list[SBOMComponent]) -> dict[str, SBOMComponent]:
    mapping: dict[str, SBOMComponent] = {}
    for component in components:
        key = component.identity_key.split("@")[0] if "@" in component.identity_key else component.name.lower()
        mapping.setdefault(key, component)
    return mapping


def _component_key(component: SBOMComponent) -> str:
    return component.identity_key.split("@")[0] if "@" in component.identity_key else component.name.lower()


def compare_sboms(db: Session, left: SBOM, right: SBOM) -> dict[str, Any]:
    left_components = list(
        db.execute(select(SBOMComponent).where(SBOMComponent.sbom_id == left.id)).scalars().all()
    )
    right_components = list(
        db.execute(select(SBOMComponent).where(SBOMComponent.sbom_id == right.id)).scalars().all()
    )
    left_map = _component_map(left_components)
    right_map = _component_map(right_components)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    upgraded: list[dict[str, Any]] = []
    downgraded: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    unchanged = 0

    for key, right_component in right_map.items():
        left_component = left_map.get(key)
        if left_component is None:
            added.append(
                {
                    "name": right_component.name,
                    "version": right_component.version,
                    "purl": right_component.purl,
                    "ecosystem": right_component.ecosystem,
                    "licenses": right_component.licenses,
                }
            )
            continue
        if (left_component.version or "") == (right_component.version or ""):
            license_changed = sorted(left_component.licenses or []) != sorted(right_component.licenses or [])
            if license_changed:
                changed.append(
                    {
                        "name": right_component.name,
                        "from": {"version": left_component.version, "licenses": left_component.licenses},
                        "to": {"version": right_component.version, "licenses": right_component.licenses},
                        "change": "licence_changed",
                    }
                )
            else:
                unchanged += 1
            continue
        try:
            direction = compare_versions(
                right_component.version, left_component.version, right_component.ecosystem or "generic"
            )
        except Exception:  # noqa: BLE001 - unknown ordering is reported as a change, not a guess
            direction = 0
        entry = {
            "name": right_component.name,
            "from": left_component.version,
            "to": right_component.version,
            "purl": right_component.purl,
            "ecosystem": right_component.ecosystem,
        }
        if direction > 0:
            upgraded.append(entry)
        elif direction < 0:
            downgraded.append(entry)
        else:
            changed.append({**entry, "change": "version_changed"})

    for key, left_component in left_map.items():
        if key not in right_map:
            removed.append(
                {
                    "name": left_component.name,
                    "version": left_component.version,
                    "purl": left_component.purl,
                    "ecosystem": left_component.ecosystem,
                    "licenses": left_component.licenses,
                }
            )

    edge_left = _edge_keys(db, left)
    edge_right = _edge_keys(db, right)

    left_scanned = left.scanned_at is not None
    right_scanned = right.scanned_at is not None
    if left_scanned and right_scanned:
        left_vulns = _vulnerability_ids(db, left)
        right_vulns = _vulnerability_ids(db, right)
        new_vulns = _vulnerability_details(db, right_vulns - left_vulns)
        resolved_vulns = _vulnerability_details(db, left_vulns - right_vulns)
        comparison = "both_scanned"
    else:
        # An unscanned document has no associations; treating that as "resolved"
        # would turn missing work into a security improvement.
        new_vulns = []
        resolved_vulns = []
        comparison = "not_comparable"

    return {
        "left": {
            "id": str(left.id),
            "created_at": left.created_at.isoformat(),
            "components": left.component_count,
            "format": left.format.value,
            "filename": left.filename,
            "scanned_at": left.scanned_at.isoformat() if left.scanned_at else None,
        },
        "right": {
            "id": str(right.id),
            "created_at": right.created_at.isoformat(),
            "components": right.component_count,
            "format": right.format.value,
            "filename": right.filename,
            "scanned_at": right.scanned_at.isoformat() if right.scanned_at else None,
        },
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "upgraded": len(upgraded),
            "downgraded": len(downgraded),
            "changed": len(changed),
            "unchanged": unchanged,
            "dependency_edges_added": len(edge_right - edge_left),
            "dependency_edges_removed": len(edge_left - edge_right),
            "new_vulnerabilities": len(new_vulns),
            "resolved_vulnerabilities": len(resolved_vulns),
            "vulnerability_comparison": comparison,
        },
        "added": sorted(added, key=lambda item: item["name"]),
        "removed": sorted(removed, key=lambda item: item["name"]),
        "upgraded": sorted(upgraded, key=lambda item: item["name"]),
        "downgraded": sorted(downgraded, key=lambda item: item["name"]),
        "changed": sorted(changed, key=lambda item: item["name"]),
        "new_vulnerabilities": new_vulns,
        "resolved_vulnerabilities": resolved_vulns,
        "note": (
            "Vulnerability comparison requires both documents to have been scanned."
            if comparison != "both_scanned"
            else "Vulnerability counts compare stored associations for each document."
        ),
    }


def _edge_keys(db: Session, sbom: SBOM) -> set[tuple[str, str]]:
    rows = db.execute(
        select(SBOMComponent.identity_key, ComponentDependency.to_component_id)
        .join(ComponentDependency, ComponentDependency.from_component_id == SBOMComponent.id)
        .where(ComponentDependency.sbom_id == sbom.id)
    ).all()
    targets = {
        component.id: component.identity_key
        for component in db.execute(
            select(SBOMComponent).where(SBOMComponent.sbom_id == sbom.id)
        ).scalars().all()
    }
    return {
        (source.split("@")[0], targets[target].split("@")[0])
        for source, target in rows
        if target in targets
    }


def _vulnerability_ids(db: Session, sbom: SBOM) -> set[uuid.UUID]:
    rows = db.execute(
        select(ProductVulnerability.vulnerability_id).where(
            ProductVulnerability.organisation_id == sbom.organisation_id,
            ProductVulnerability.sbom_id == sbom.id,
        )
    ).scalars().all()
    return set(rows)


def _vulnerability_details(db: Session, ids: set[uuid.UUID]) -> list[dict[str, Any]]:
    if not ids:
        return []
    rows = db.execute(select(Vulnerability).where(Vulnerability.id.in_(ids))).scalars().all()
    return sorted(
        (
            {
                "canonical_id": row.canonical_id,
                "severity": row.severity.value,
                "cvss": row.cvss_score,
                "known_exploited": row.is_known_exploited,
            }
            for row in rows
        ),
        key=lambda item: item["canonical_id"],
    )


def dependency_graph(db: Session, sbom: SBOM, *, max_nodes: int = 800) -> dict[str, Any]:
    components = list(
        db.execute(
            select(SBOMComponent).where(SBOMComponent.sbom_id == sbom.id).limit(max_nodes)
        ).scalars().all()
    )
    ids = {component.id for component in components}
    edges = list(
        db.execute(
            select(ComponentDependency).where(ComponentDependency.sbom_id == sbom.id)
        ).scalars().all()
    )
    nodes = [
        {
            "id": str(component.id),
            "name": component.name,
            "version": component.version,
            "purl": component.purl,
            "ecosystem": component.ecosystem,
            "type": component.component_type,
            "licenses": component.licenses,
            "is_direct": bool(component.metadata_extra.get("is_direct", True)),
        }
        for component in components
    ]
    links = [
        {
            "source": str(edge.from_component_id) if edge.from_component_id else None,
            "target": str(edge.to_component_id),
            "type": edge.relationship_type,
        }
        for edge in edges
        if edge.to_component_id in ids and (edge.from_component_id is None or edge.from_component_id in ids)
    ]
    return {
        "sbom_id": str(sbom.id),
        "nodes": nodes,
        "links": links,
        "truncated": len(components) >= max_nodes,
    }


def transitive_summary(db: Session, sbom: SBOM) -> dict[str, Any]:
    """Depth of the dependency graph and the components only reachable indirectly."""
    components = list(
        db.execute(select(SBOMComponent).where(SBOMComponent.sbom_id == sbom.id)).scalars().all()
    )
    by_id = {component.id: component for component in components}
    edges = list(
        db.execute(select(ComponentDependency).where(ComponentDependency.sbom_id == sbom.id)).scalars().all()
    )
    children: dict[uuid.UUID, list[uuid.UUID]] = {}
    parents: dict[uuid.UUID, list[uuid.UUID]] = {}
    roots: set[uuid.UUID] = set()
    for edge in edges:
        if edge.from_component_id:
            children.setdefault(edge.from_component_id, []).append(edge.to_component_id)
            parents.setdefault(edge.to_component_id, []).append(edge.from_component_id)
        else:
            roots.add(edge.to_component_id)

    depth: dict[uuid.UUID, int] = {}
    queue = [(root, 1) for root in roots]
    while queue:
        node, level = queue.pop(0)
        if node in depth and depth[node] <= level:
            continue
        depth[node] = level
        for child in children.get(node, []):
            queue.append((child, level + 1))

    direct = {node for node in by_id if node not in parents or node in roots}
    transitive = [node for node in by_id if node not in direct]
    return {
        "components": len(components),
        "edges": len(edges),
        "roots": len(roots),
        "direct": len(direct),
        "transitive": len(transitive),
        "max_depth": max(depth.values()) if depth else 0,
        "unreachable": [
            by_id[node].name
            for node in by_id
            if node not in depth and node not in direct
        ][:50],
    }
