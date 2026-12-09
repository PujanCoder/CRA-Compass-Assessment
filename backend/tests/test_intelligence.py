"""Continuous-intelligence tests: risk, remediation, monitoring, reachability,
supply chain, attack surface, compliance verification and the assistant.

The vulnerability transport is stubbed exactly as in the correlation tests, so
these tests exercise the real services, the real database and the real API.
"""

from __future__ import annotations

import io
import json
import uuid
import zipfile
from datetime import UTC, datetime

import pytest

from app.db.session import SessionLocal
from app.models.compliance import BackgroundJob
from app.models.enums import JobStatus
from tests.conftest import (
    create_product,
    csrf_headers,
    cyclonedx_document,
    register,
    upload_sbom,
)
from tests.test_vulnerabilities import _prepare, stub  # noqa: F401 - fixture reuse


def _sync(client, headers, sbom_id, include_nvd=True):
    response = client.post(
        "/api/v1/vulnerabilities/sync",
        json={"sbom_id": sbom_id, "include_nvd": include_nvd},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return response.json()["report"]


def _zip(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Risk
# ---------------------------------------------------------------------------
def test_risk_score_is_explainable(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])

    response = client.get(f"/api/v1/products/{product['id']}/risk", headers=headers)
    assert response.status_code == 200, response.text
    payload = response.json()

    assert 0 <= payload["score"] <= 100
    assert payload["model"] == "cra-compass-contextual-v1"
    assert payload["counts"]["findings"] == 1
    assert payload["counts"]["kev"] == 1
    finding = payload["findings"][0]
    factors = {factor["key"]: factor for factor in finding["factors"]}
    assert set(factors) == {
        "cvss",
        "epss",
        "kev",
        "reachability",
        "exposure",
        "criticality",
        "patch_available",
        "mitigation",
    }
    # A KEV listing must contribute its full weight and be explained.
    assert factors["kev"]["fraction"] == 1.0
    assert factors["kev"]["contribution"] == pytest.approx(payload["weights"]["kev"])
    assert "Known Exploited" in factors["kev"]["evidence"]
    assert finding["band"] in {"critical", "high", "medium", "low", "info"}
    assert any("Upgrade" in action or "fixed" in action for action in finding["actions"])


def test_risk_recompute_persists_history(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])

    first = client.post(f"/api/v1/products/{product['id']}/risk/recompute", headers=headers)
    assert first.status_code == 201, first.text
    second = client.post(f"/api/v1/products/{product['id']}/risk/recompute", headers=headers)
    assert second.status_code == 201

    history = client.get(
        f"/api/v1/products/{product['id']}/risk/history", headers=headers
    ).json()["history"]
    assert len(history) == 2
    assert history[0]["score"] == history[1]["score"]
    assert history[0]["trigger"] == "manual"


def test_risk_weights_are_configurable(client, stub, monkeypatch):  # noqa: F811
    from app.core.config import settings

    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])
    baseline = client.get(f"/api/v1/products/{product['id']}/risk", headers=headers).json()

    monkeypatch.setattr(settings, "risk_weights", '{"kev": 40}')
    boosted = client.get(f"/api/v1/products/{product['id']}/risk", headers=headers).json()
    assert boosted["findings"][0]["score"] > baseline["findings"][0]["score"]
    assert boosted["weights"]["kev"] == 40.0


# ---------------------------------------------------------------------------
# Remediation
# ---------------------------------------------------------------------------
def test_remediation_created_by_sync_and_verified_after_upgrade(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])

    listing = client.get("/api/v1/remediation", headers=headers).json()
    assert listing["total"] >= 1
    task = listing["items"][0]
    assert task["status"] == "open"
    assert task["recommended_version"] == "3.2.13"
    assert "CVE-2022-28346" in task["title"] or "GHSA" in task["title"]

    # The product is upgraded past the fixed version in a new SBOM.
    upgraded = cyclonedx_document(
        components=[
            {
                "type": "library",
                "bom-ref": "pkg:pypi/django@3.2.14",
                "name": "django",
                "version": "3.2.14",
                "purl": "pkg:pypi/django@3.2.14",
                "licenses": [{"license": {"id": "BSD-3-Clause"}}],
            }
        ]
    )
    upload_sbom(client, headers, product["id"], upgraded, filename="bom-v2.json")

    verified = client.post(f"/api/v1/remediation/{task['id']}/verify", headers=headers)
    assert verified.status_code == 200, verified.text
    body = verified.json()
    assert body["resolved"] is True
    assert body["reason"] == "version_fixed"
    assert body["task"]["status"] == "verified"
    assert "3.2.14" in body["task"]["verification_note"]


def test_remediation_verify_reports_unresolved_when_still_affected(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])
    task = client.get("/api/v1/remediation", headers=headers).json()["items"][0]

    result = client.post(f"/api/v1/remediation/{task['id']}/verify", headers=headers).json()
    assert result["resolved"] is False
    assert result["reason"] == "still_affected"
    assert result["installed"] == "3.2.0"
    assert result["fixed"] == "3.2.13"
    assert result["task"]["status"] == "open"


def test_remediation_backfill_is_idempotent(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])

    from sqlalchemy import delete

    from app.models.intelligence import RemediationTask

    with SessionLocal() as db:
        db.execute(delete(RemediationTask))
        db.commit()
    assert client.get("/api/v1/remediation", headers=headers).json()["total"] == 0

    first = client.post(
        f"/api/v1/products/{product['id']}/remediation/backfill", headers=headers
    ).json()
    second = client.post(
        f"/api/v1/products/{product['id']}/remediation/backfill", headers=headers
    ).json()
    assert first["tasks_created"] >= 1
    assert second["tasks_created"] == 0


def test_remediation_status_transition_is_audited(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])
    task = client.get("/api/v1/remediation", headers=headers).json()["items"][0]

    response = client.patch(
        f"/api/v1/remediation/{task['id']}",
        json={"status": "in_progress", "note": "Scheduled for the next maintenance window"},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "in_progress"

    audit = client.get("/api/v1/audit-logs", headers=headers, params={"limit": 50}).json()
    actions = [item["action"] for item in audit["items"]]
    assert "remediation.updated" in actions


# ---------------------------------------------------------------------------
# Monitoring
# ---------------------------------------------------------------------------
def test_sync_cycle_creates_job_events_and_snapshot(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])

    response = client.post("/api/v1/system/sync/run", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "succeeded"
    assert body["products"] == 1
    assert body["synced"] == 1

    events = client.get("/api/v1/system/events", headers=headers).json()["events"]
    types = {event["type"] for event in events}
    assert "sync_completed" in types
    assert "risk_changed" in types

    scheduler = client.get("/api/v1/system/scheduler", headers=headers).json()
    assert scheduler["jobs"][0]["id"] == body["job_id"]
    assert scheduler["jobs"][0]["status"] == "succeeded"


def test_sync_cycle_is_idempotent_while_running(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])
    org_id = client.get("/api/v1/auth/me").json()["organisation"]["id"]

    with SessionLocal() as db:
        db.add(
            BackgroundJob(
                organisation_id=uuid.UUID(org_id),
                kind="vulnerability_sync",
                status=JobStatus.RUNNING,
                payload={"trigger": "test"},
                started_at=datetime.now(UTC),
            )
        )
        db.commit()

    response = client.post("/api/v1/system/sync/run", headers=headers)
    assert response.status_code == 200
    assert response.json()["skipped"] == "sync_already_running"


def test_source_health_reports_every_source(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])
    payload = client.get("/api/v1/system/sources/health", headers=headers).json()
    names = {item["source"] for item in payload["sources"]}
    assert {"osv", "nvd", "kev", "epss"} <= names
    assert payload["offline_mode"] is False


# ---------------------------------------------------------------------------
# SBOM comparison, supply chain, attack surface
# ---------------------------------------------------------------------------
def test_sbom_diff_detects_upgrade_add_and_remove(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)

    v2 = cyclonedx_document(
        components=[
            {
                "type": "library",
                "bom-ref": "pkg:pypi/django@3.2.14",
                "name": "django",
                "version": "3.2.14",
                "purl": "pkg:pypi/django@3.2.14",
            },
            {
                "type": "library",
                "bom-ref": "pkg:pypi/requests@2.31.0",
                "name": "requests",
                "version": "2.31.0",
                "purl": "pkg:pypi/requests@2.31.0",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
        ]
    )
    second = upload_sbom(client, headers, product["id"], v2, filename="bom-v2.json")

    diff = client.get(
        f"/api/v1/sboms/{sbom['id']}/diff/{second['id']}", headers=headers
    ).json()
    assert diff["summary"]["upgraded"] == 1
    assert diff["upgraded"][0]["name"] == "django"
    assert diff["upgraded"][0]["from"] == "3.2.0"
    assert diff["upgraded"][0]["to"] == "3.2.14"
    assert diff["summary"]["added"] == 1
    assert diff["added"][0]["name"] == "requests"

    reverse = client.get(
        f"/api/v1/sboms/{second['id']}/diff/{sbom['id']}", headers=headers
    ).json()
    assert reverse["summary"]["removed"] == 1
    assert reverse["removed"][0]["name"] == "requests"


def test_sbom_diff_rejects_different_products(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    other = create_product(client, headers, name="Other Product")
    other_sbom = upload_sbom(client, headers, other["id"], cyclonedx_document())

    response = client.get(
        f"/api/v1/sboms/{sbom['id']}/diff/{other_sbom['id']}", headers=headers
    )
    assert response.status_code == 422


def test_supply_chain_report_flags_missing_licence(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    report = client.get(
        f"/api/v1/sboms/{sbom['id']}/supply-chain", headers=headers
    ).json()
    assert report["licenses"]["total_components"] == 1
    assert report["licenses"]["families"]["permissive"] == 1
    assert report["end_of_life"]["network_used"] is False
    assert report["duplicate_groups"] == 0


def test_dependency_graph_and_transitive_summary(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    graph = client.get(f"/api/v1/sboms/{sbom['id']}/graph", headers=headers).json()
    node_ids = {node["id"] for node in graph["nodes"]}
    assert len(node_ids) == 1
    assert all(link["target"] in node_ids for link in graph["links"])
    assert graph["transitive"]["components"] == 1
    assert graph["transitive"]["edges"] == len(graph["links"])


def test_attack_surface_classifies_entry_points_and_paths(client, stub):  # noqa: F811
    payload = register(client, "surface@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers, name="Surface App")
    document = cyclonedx_document(
        components=[
            {
                "type": "library",
                "bom-ref": "pkg:pypi/flask@2.0.0",
                "name": "flask",
                "version": "2.0.0",
                "purl": "pkg:pypi/flask@2.0.0",
            },
            {
                "type": "library",
                "bom-ref": "pkg:pypi/django@3.2.0",
                "name": "django",
                "version": "3.2.0",
                "purl": "pkg:pypi/django@3.2.0",
            },
        ]
    )
    document = json.loads(document)
    document["dependencies"] = [
        {"ref": "root", "dependsOn": ["pkg:pypi/flask@2.0.0"]},
        {"ref": "pkg:pypi/flask@2.0.0", "dependsOn": ["pkg:pypi/django@3.2.0"]},
    ]
    sbom = upload_sbom(client, headers, product["id"], json.dumps(document).encode())
    _sync(client, headers, sbom["id"])

    surface = client.get(
        f"/api/v1/products/{product['id']}/attack-surface", headers=headers
    ).json()
    entry_names = {entry["name"] for entry in surface["entry_points"]}
    assert "flask" in entry_names
    assert surface["summary"]["entry_points"] >= 1
    assert surface["summary"]["hypothetical_paths"] >= 1
    path = surface["paths"][0]
    assert path["path_type"] == "hypothetical"
    assert path["terminal"] == "django"
    assert "heuristic" in path["basis"]


# ---------------------------------------------------------------------------
# Reachability
# ---------------------------------------------------------------------------
def test_reachability_import_evidence_updates_assessment(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])

    archive = _zip({"app/main.py": "import django\nfrom django.db import connection\nconnection.cursor()\n"})
    response = client.post(
        f"/api/v1/products/{product['id']}/reachability",
        files={"file": ("src.zip", archive, "application/zip")},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["files_scanned"] == 1
    assert [item["name"] for item in body["imported_components"]] == ["django"]
    assert body["imported_components"][0]["called_symbols"]
    assert body["assessments_updated"] >= 1
    assert body["evidence_id"]

    assessments = client.get("/api/v1/assessments", headers=headers).json()["items"]
    assert assessments[0]["reachability"] == "static_call_path"
    assert assessments[0]["factors"]["reachability_evidence"]["call_level_evidence"] is True


def test_reachability_rejects_path_traversal(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    archive = _zip({"../escape.py": "import django\n"})
    response = client.post(
        f"/api/v1/products/{product['id']}/reachability",
        files={"file": ("src.zip", archive, "application/zip")},
        headers=headers,
    )
    assert response.status_code == 422
    assert "Unsafe path" in json.dumps(response.json())


def test_reachability_rejects_non_zip(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    response = client.post(
        f"/api/v1/products/{product['id']}/reachability",
        files={"file": ("src.zip", b"not a zip", "application/zip")},
        headers=headers,
    )
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# Compliance verification
# ---------------------------------------------------------------------------
def test_compliance_verification_level_requires_evidence(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    compliance = client.get(
        f"/api/v1/products/{product['id']}/compliance", headers=headers
    ).json()
    requirement_id = compliance["mappings"][0]["requirement_id"]

    blocked = client.patch(
        f"/api/v1/products/{product['id']}/compliance/{requirement_id}",
        json={
            "status": "compliant",
            "verification_level": "technically_verified",
            "evidence_ids": [],
        },
        headers=headers,
    )
    assert blocked.status_code == 422

    evidence = client.post(
        "/api/v1/evidence",
        json={
            "evidence_type": "human_approval",
            "title": "Security review sign-off",
            "source": "internal review",
            "content": "Reviewed against Annex I Part I.",
            "product_id": product["id"],
        },
        headers=headers,
    )
    assert evidence.status_code == 201, evidence.text

    accepted = client.patch(
        f"/api/v1/products/{product['id']}/compliance/{requirement_id}",
        json={
            "status": "compliant",
            "verification_level": "technically_verified",
            "evidence_ids": [evidence.json()["id"]],
            "responsible_person": "Rita Reviewer",
        },
        headers=headers,
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["verification_level"] == "technically_verified"
    assert accepted.json()["responsible_person"] == "Rita Reviewer"


def test_compliance_readiness_and_export(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    readiness = client.get(
        f"/api/v1/products/{product['id']}/compliance/readiness", headers=headers
    ).json()
    assert readiness["total_requirements"] > 0
    assert readiness["gap_count"] == readiness["total_requirements"]
    assert readiness["evidence_completeness_percent"] == 0.0

    export = client.get(
        f"/api/v1/products/{product['id']}/compliance/export",
        headers=headers,
        params={"format": "json"},
    )
    assert export.status_code == 200
    body = export.json()
    assert body["disclaimer"].startswith("CRA Compass maps")
    assert len(body["requirements"]) == readiness["total_requirements"]

    csv_export = client.get(
        f"/api/v1/products/{product['id']}/compliance/export",
        headers=headers,
        params={"format": "csv"},
    )
    assert csv_export.status_code == 200
    assert csv_export.headers["content-type"].startswith("text/csv")
    assert "requirement_id" in csv_export.text


# ---------------------------------------------------------------------------
# Assistant
# ---------------------------------------------------------------------------
def test_assistant_explains_risk_from_records(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])

    response = client.post(
        "/api/v1/assistant/ask",
        json={"question": "Why does Widget have this risk score?", "product_id": product["id"]},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["generated_by"] == "rules"
    assert body["ai_enabled"] is False
    assert "/100" in body["answer"]
    assert body["grounding"]


def test_assistant_explains_known_vulnerability(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])

    body = client.post(
        "/api/v1/assistant/ask",
        json={"question": "Explain CVE-2022-28346"},
        headers=headers,
    ).json()
    assert "CVE-2022-28346" in body["answer"]
    assert any(item["type"] == "vulnerability" for item in body["grounding"])


def test_assistant_does_not_invent_unknown_cve(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    body = client.post(
        "/api/v1/assistant/ask",
        json={"question": "Explain CVE-1999-0001"},
        headers=headers,
    ).json()
    assert "No record" in body["answer"]
    assert body["grounding"] == []


# ---------------------------------------------------------------------------
# Tenant isolation for the new endpoints
# ---------------------------------------------------------------------------
def test_cross_tenant_intelligence_is_denied(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])

    other = register(client, "intruder@example.com", organisation="Intruder Org")
    other_headers = csrf_headers(other)
    for path in (
        f"/api/v1/products/{product['id']}/risk",
        f"/api/v1/products/{product['id']}/attack-surface",
        f"/api/v1/sboms/{sbom['id']}/supply-chain",
    ):
        assert client.get(path, headers=other_headers).status_code == 404
    assert client.get("/api/v1/remediation", headers=other_headers).json()["total"] == 0
    assert client.get("/api/v1/system/events", headers=other_headers).json()["events"] == []


def test_events_cursor_returns_only_newer_events(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])
    events = client.get("/api/v1/system/events", headers=headers).json()["events"]
    assert events
    last = events[-1]["id"]

    newer = client.get(
        "/api/v1/system/events", headers=headers, params={"after": last}
    ).json()["events"]
    assert all(event["id"] != last for event in newer)


def test_sbom_diff_does_not_report_unscanned_document_as_resolved(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])

    upgraded = cyclonedx_document(
        components=[
            {
                "type": "library",
                "bom-ref": "pkg:pypi/django@3.2.14",
                "name": "django",
                "version": "3.2.14",
                "purl": "pkg:pypi/django@3.2.14",
            }
        ]
    )
    second = upload_sbom(client, headers, product["id"], upgraded, filename="bom-v2.json")

    diff = client.get(f"/api/v1/sboms/{sbom['id']}/diff/{second['id']}", headers=headers).json()
    assert diff["left"]["scanned_at"] is not None
    assert diff["right"]["scanned_at"] is None
    assert diff["summary"]["vulnerability_comparison"] == "not_comparable"
    assert diff["summary"]["new_vulnerabilities"] == 0
    assert diff["summary"]["resolved_vulnerabilities"] == 0
    assert diff["new_vulnerabilities"] == []
    assert diff["resolved_vulnerabilities"] == []
    assert "scanned" in diff["note"]

    _sync(client, headers, second["id"])
    compared = client.get(f"/api/v1/sboms/{sbom['id']}/diff/{second['id']}", headers=headers).json()
    assert compared["summary"]["vulnerability_comparison"] == "both_scanned"
    assert compared["right"]["scanned_at"] is not None


def test_sync_marks_sbom_scanned_and_exposes_timestamp(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    assert sbom["scanned_at"] is None

    _sync(client, headers, sbom["id"])

    detail = client.get(f"/api/v1/sboms/{sbom['id']}", headers=headers).json()
    assert detail["scanned_at"] is not None
    parsed = datetime.fromisoformat(detail["scanned_at"])
    reference = datetime.now(UTC).replace(tzinfo=None)
    assert parsed <= reference


def test_product_counts_are_deduplicated_across_sboms(client, stub):  # noqa: F811
    """A component present in two SBOMs must not double-count its findings."""
    headers, product, first = _prepare(client)
    _sync(client, headers, first["id"])
    second = upload_sbom(client, headers, product["id"], cyclonedx_document(), filename="repeat.json")
    _sync(client, headers, second["id"])

    listed = client.get("/api/v1/products", headers=headers).json()["items"][0]
    detail = client.get(f"/api/v1/dashboard/products/{product['id']}", headers=headers).json()
    overview = client.get("/api/v1/dashboard/overview", headers=headers).json()

    assert listed["sbom_count"] == 2
    assert listed["vulnerability_count"] == 1
    assert listed["critical_count"] == 1
    assert detail["severity_distribution"]["critical"] == 1
    assert overview["totals"]["vulnerabilities"] == 1
    assert sum(overview["severity_distribution"].values()) == 1
    assert sum(week["critical"] + week["high"] + week["other"] for week in overview["trend"]) == 1
    # One CVE on one package is one review item, however many SBOMs mention it.
    assessments = client.get("/api/v1/assessments", headers=headers).json()
    assert assessments["total"] == 1
    assert overview["totals"]["unresolved_assessments"] == 1
    assert overview["totals"]["pending_reviews"] == 1
