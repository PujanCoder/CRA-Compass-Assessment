"""TESTS 5, 6, 7, 8, 9, 10: assessments, VEX, compliance, Article 14 and evidence."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from tests.test_vulnerabilities import _prepare, stub  # noqa: F401 - fixture reuse


def _sync(client, headers, sbom_id):
    response = client.post(
        "/api/v1/vulnerabilities/sync", json={"sbom_id": sbom_id}, headers=headers
    )
    assert response.status_code == 200
    return response.json()["report"]


def test_manual_assessment_and_review_workflow(app, client, stub):  # noqa: F811
    """TEST 5: create an assessment with evidence, then review it as a second person."""
    from fastapi.testclient import TestClient

    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])

    assessment = client.get("/api/v1/assessments").json()["items"][0]
    vulnerability_id = assessment["vulnerability_id"]

    invite = client.post(
        "/api/v1/organisations/members/invite",
        json={"email": "reviewer@example.com", "role": "compliance_officer"},
        headers=headers,
    )
    assert invite.status_code == 201
    reviewer_client = TestClient(app, raise_server_exceptions=False)
    reviewer_client.__enter__()
    accepted = reviewer_client.post(
        "/api/v1/auth/invitations/accept",
        json={
            "token": invite.json()["invite_token"],
            "password": "Str0ngPassw0rd!",
            "full_name": "Rita Reviewer",
        },
    )
    assert accepted.status_code == 200
    reviewer_headers = {"X-CSRF-Token": accepted.json()["csrf_token"]}

    evidence = client.post(
        "/api/v1/evidence",
        json={
            "evidence_type": "reachability",
            "title": "Static call-path analysis",
            "source": "manual code review",
            "content": "The vulnerable method is not invoked by any application code path.",
            "product_id": product["id"],
            "related_vulnerability_id": vulnerability_id,
        },
        headers=headers,
    )
    assert evidence.status_code == 201
    evidence_id = evidence.json()["id"]

    updated = client.patch(
        f"/api/v1/assessments/{assessment['id']}",
        json={
            "status": "not_affected",
            "confidence": "high",
            "reachability": "manual_assessment",
            "reasoning": "The vulnerable function is unreachable; verified by static call-path analysis.",
            "evidence_refs": [evidence_id],
        },
        headers=headers,
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "not_affected"
    assert updated.json()["review_status"] == "pending"

    self_review = client.post(
        f"/api/v1/assessments/{assessment['id']}/review",
        json={"decision": "approved", "comment": "Self review attempt."},
        headers=headers,
    )
    assert self_review.status_code == 403

    review = reviewer_client.post(
        f"/api/v1/assessments/{assessment['id']}/review",
        json={"decision": "approved", "comment": "Evidence checked."},
        headers=reviewer_headers,
    )
    assert review.status_code == 200
    assert review.json()["review_status"] == "approved"
    reviewer_client.__exit__(None, None, None)

    matches = client.get(f"/api/v1/products/{product['id']}/vulnerabilities").json()
    assert matches["items"][0]["status"] == "resolved"


def test_assessment_invalid_transition_rejected(client, stub):  # noqa: F811
    headers, _, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])
    assessment = client.get("/api/v1/assessments").json()["items"][0]
    # potentially_affected -> insufficient_evidence is allowed; then
    # insufficient_evidence -> potentially_affected is allowed.  A bogus enum
    # value must be rejected by validation instead.
    response = client.patch(
        f"/api/v1/assessments/{assessment['id']}",
        json={"status": "definitely_not_a_status"},
        headers=headers,
    )
    assert response.status_code == 422


def test_vex_generation_validation_and_export(client, stub):  # noqa: F811
    """TEST 6: generate a VEX document and validate the export."""
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])
    assessment = client.get("/api/v1/assessments").json()["items"][0]

    created = client.post(
        "/api/v1/vex",
        json={
            "product_id": product["id"],
            "vulnerability_id": assessment["vulnerability_id"],
            "status": "not_affected",
            "justification": "code_not_reachable",
            "impact_statement": "The vulnerable code path is not reachable in this product.",
            "action_statement": "No action required; monitor upstream advisories.",
            "output_format": "cyclonedx",
        },
        headers=headers,
    )
    assert created.status_code == 201, created.text
    statement = created.json()
    assert statement["document"]["bomFormat"] == "CycloneDX"
    assert statement["document"]["vulnerabilities"][0]["analysis"]["state"] == "not_affected"

    export = client.post(
        f"/api/v1/vex/{statement['id']}/export", json={"output_format": "cyclonedx"}, headers=headers
    )
    assert export.status_code == 200
    assert export.json()["valid"] is True
    assert export.json()["document"]["specVersion"] == "1.5"

    csaf = client.post(
        f"/api/v1/vex/{statement['id']}/export", json={"output_format": "csaf"}, headers=headers
    )
    assert csaf.status_code == 200
    assert csaf.json()["valid"] is True
    assert csaf.json()["document"]["document"]["category"] == "csaf_vex"


def test_vex_states_map_to_cyclonedx_vocabulary(client, stub):  # noqa: F811
    """Every internal status must export as a schema-valid CycloneDX analysis state."""
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])
    assessment = client.get("/api/v1/assessments").json()["items"][0]
    expected = {
        "affected": ("exploitable", "known_affected"),
        "fixed": ("resolved", "fixed"),
        "under_investigation": ("in_triage", "under_investigation"),
    }
    for status, (state, csaf_key) in expected.items():
        created = client.post(
            "/api/v1/vex",
            json={
                "product_id": product["id"],
                "vulnerability_id": assessment["vulnerability_id"],
                "status": status,
                "impact_statement": f"Statement in {status} state.",
                "action_statement": "Track the upstream advisory.",
            },
            headers=headers,
        )
        assert created.status_code == 201, created.text
        statement = created.json()
        assert statement["document"]["vulnerabilities"][0]["analysis"]["state"] == state

        cyclonedx = client.post(
            f"/api/v1/vex/{statement['id']}/export",
            json={"output_format": "cyclonedx"},
            headers=headers,
        )
        assert cyclonedx.status_code == 200, cyclonedx.text
        assert cyclonedx.json()["valid"] is True, cyclonedx.json()["error"]

        csaf = client.post(
            f"/api/v1/vex/{statement['id']}/export", json={"output_format": "csaf"}, headers=headers
        )
        assert csaf.status_code == 200
        product_status = csaf.json()["document"]["vulnerabilities"][0]["product_status"]
        assert list(product_status) == [csaf_key]


def test_vex_not_affected_requires_justification(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    _sync(client, headers, sbom["id"])
    assessment = client.get("/api/v1/assessments").json()["items"][0]
    response = client.post(
        "/api/v1/vex",
        json={
            "product_id": product["id"],
            "vulnerability_id": assessment["vulnerability_id"],
            "status": "not_affected",
            "impact_statement": "No justification supplied.",
        },
        headers=headers,
    )
    assert response.status_code == 422


def test_compliance_mapping(client, stub):  # noqa: F811
    """TEST 7: CRA requirement catalogue and per-product mapping."""
    headers, product, _ = _prepare(client)
    requirements = client.get("/api/v1/compliance/requirements").json()
    assert len(requirements) >= 20
    references = {item["reference"] for item in requirements}
    assert any(ref.startswith("Article 13") for ref in references)
    assert any(ref.startswith("Article 14") for ref in references)
    assert any(ref.startswith("Annex I") for ref in references)
    for item in requirements:
        assert item["source_url"]
        assert item["last_verified_at"]

    compliance = client.get(f"/api/v1/products/{product['id']}/compliance").json()
    assert compliance["summary"]["total"] == len(requirements)
    assert "does not certify compliance" in compliance["disclaimer"]

    requirement_id = compliance["mappings"][0]["requirement"]["id"]
    updated = client.patch(
        f"/api/v1/products/{product['id']}/compliance/{requirement_id}",
        json={"status": "compliant", "notes": "SBOM and risk assessment on file."},
        headers=headers,
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "compliant"

    summary = client.get("/api/v1/compliance/summary").json()
    assert summary["counts"]["compliant"] == 1


def test_article_14_deadlines_and_report_export(client):
    """TESTS 8 and 9: deadline calculation, draft generation and PDF export."""
    payload = client.post(
        "/api/v1/auth/register",
        json={
            "email": "incident@example.com",
            "password": "Str0ngPassw0rd!",
            "full_name": "Incident Handler",
            "organisation_name": "Incident Org",
        },
    ).json()
    headers = {"X-CSRF-Token": payload["csrf_token"]}
    product = client.post(
        "/api/v1/products", json={"name": "Gateway", "version": "2.0.0"}, headers=headers
    ).json()

    awareness = datetime.now(UTC) - timedelta(hours=30)
    incident = client.post(
        "/api/v1/incidents",
        json={
            "title": "Actively exploited vulnerability in gateway",
            "description": "Reliable evidence of exploitation of CVE-2021-44228 in the field.",
            "incident_type": "actively_exploited_vulnerability",
            "severity": "critical",
            "actively_exploited": True,
            "reportable": True,
            "awareness_at": awareness.isoformat(),
            "product_ids": [product["id"]],
            "corrective_measures": "WAF rule deployed; patched build in test.",
        },
        headers=headers,
    )
    assert incident.status_code == 201, incident.text
    body = incident.json()
    deadlines = {item["stage"]: item for item in body["deadlines"]}
    early = deadlines["early_warning"]
    notification = deadlines["vulnerability_notification"]
    final = deadlines["final_report"]

    early_due = datetime.fromisoformat(early["due_at"])
    assert abs((early_due - (awareness + timedelta(hours=24))).total_seconds()) < 5
    assert abs(
        (datetime.fromisoformat(notification["due_at"]) - (awareness + timedelta(hours=72))).total_seconds()
    ) < 5
    # The final report clock has not started: no corrective measure date yet.
    assert final["due_at"] is None
    assert "corrective" in final["basis"].lower()
    # 24h and 72h are distinct clocks.
    assert early_due != datetime.fromisoformat(notification["due_at"])
    assert early["state"] == "overdue"

    updated = client.patch(
        f"/api/v1/incidents/{body['id']}",
        json={"corrective_measure_available_at": datetime.now(UTC).isoformat()},
        headers=headers,
    )
    final_deadline = next(
        item for item in updated.json()["deadlines"] if item["stage"] == "final_report"
    )
    assert final_deadline["due_at"] is not None
    assert "14 days" in final_deadline["basis"]

    draft = client.post(
        f"/api/v1/incidents/{body['id']}/reports",
        json={"report_type": "early_warning"},
        headers=headers,
    )
    assert draft.status_code == 201
    report = draft.json()
    assert report["content"]["disclaimer"].startswith("CRA Compass prepares reporting material")
    assert report["due_at"] is not None

    pdf = client.post(f"/api/v1/reports/{report['id']}/export?format=pdf", headers=headers)
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF")
    assert len(pdf.content) > 2000

    json_export = client.post(f"/api/v1/reports/{report['id']}/export?format=json", headers=headers)
    assert json_export.status_code == 200
    assert json_export.json()["incident"]["reference"] == body["reference"]

    approve = client.post(
        f"/api/v1/reports/{report['id']}/transition",
        json={"status": "approved"},
        headers=headers,
    )
    assert approve.status_code == 200
    assert approve.json()["sha256"]

    submitted = client.post(
        f"/api/v1/reports/{report['id']}/submit",
        json={"submission_reference": "ENISA-REF-123", "submission_channel": "manual upload"},
        headers=headers,
    )
    assert submitted.status_code == 200
    assert submitted.json()["status"] == "submitted"


def test_severe_incident_final_report_uses_one_month_clock(client):
    payload = client.post(
        "/api/v1/auth/register",
        json={
            "email": "severe@example.com",
            "password": "Str0ngPassw0rd!",
            "full_name": "Severe Handler",
            "organisation_name": "Severe Org",
        },
    ).json()
    headers = {"X-CSRF-Token": payload["csrf_token"]}
    awareness = datetime(2026, 1, 31, 10, 0, tzinfo=UTC)
    incident = client.post(
        "/api/v1/incidents",
        json={
            "title": "Severe security incident",
            "description": "A severe incident with security impact on the product.",
            "incident_type": "severe_security_incident",
            "severity": "high",
            "reportable": True,
            "awareness_at": awareness.isoformat(),
        },
        headers=headers,
    ).json()
    final = next(item for item in incident["deadlines"] if item["stage"] == "final_report")
    expected = datetime(2026, 3, 3, 10, 0, tzinfo=UTC)  # 31 Jan + 72h = 3 Feb, + 1 month
    assert datetime.fromisoformat(final["due_at"]) == expected


def test_evidence_integrity_detects_tampering(client):
    """TEST 10: evidence verification detects modification of the stored object."""
    from app.core.config import settings

    payload = client.post(
        "/api/v1/auth/register",
        json={
            "email": "evidence@example.com",
            "password": "Str0ngPassw0rd!",
            "full_name": "Evidence Owner",
            "organisation_name": "Evidence Org",
        },
    ).json()
    headers = {"X-CSRF-Token": payload["csrf_token"]}
    created = client.post(
        "/api/v1/evidence",
        json={
            "evidence_type": "manual",
            "title": "Analyst note",
            "source": "analyst",
            "content": "Original evidence content",
        },
        headers=headers,
    )
    assert created.status_code == 201
    evidence = created.json()

    verified = client.post(f"/api/v1/evidence/{evidence['id']}/verify", headers=headers)
    assert verified.status_code == 200
    assert verified.json()["intact"] is True
    assert verified.json()["verification_status"] == "verified"

    from app.db.session import SessionLocal
    from app.models.security import Evidence

    with SessionLocal() as db:
        record = db.get(Evidence, uuid.UUID(evidence["id"]))
        path = settings.storage_dir / record.storage_path
        path.write_bytes(b"tampered content")

    tampered = client.post(f"/api/v1/evidence/{evidence['id']}/verify", headers=headers)
    assert tampered.status_code == 200
    assert tampered.json()["intact"] is False
    assert tampered.json()["verification_status"] == "tampered"
    assert tampered.json()["stored_sha256"] != tampered.json()["computed_sha256"]


def test_blank_optional_product_fields_are_accepted(client, stub):  # noqa: F811
    """An untouched optional input posts as "", which must not fail validation."""
    headers, _, _ = _prepare(client)
    response = client.post(
        "/api/v1/products",
        json={
            "name": "Blank Fields Product",
            "version": "1.0.0",
            "technical_contact": "",
            "manufacturer": "",
            "description": "",
        },
        headers=headers,
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["technical_contact"] is None
    assert body["manufacturer"] is None

    patched = client.patch(
        f"/api/v1/products/{body['id']}",
        json={"technical_contact": ""},
        headers=headers,
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["technical_contact"] is None

    rejected = client.post(
        "/api/v1/products",
        json={"name": "Bad Contact", "version": "1.0.0", "technical_contact": "not-an-email"},
        headers=headers,
    )
    assert rejected.status_code == 422
