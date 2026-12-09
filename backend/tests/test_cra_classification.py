"""CRA scope screening, Annex classification and the security release gate.

The screening engine is tested directly (pure functions) and through the API so
that persistence, tenancy, permissions and the audit trail are exercised too.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from app.db.session import SessionLocal
from app.models.enums import Severity
from app.models.intelligence import RemediationTask
from app.models.security import Vulnerability
from app.services import cra_classification as cc
from app.services.cra_classification import Facts, evaluate
from tests.conftest import create_product, csrf_headers, cyclonedx_document, register, upload_sbom
from tests.test_vulnerabilities import _prepare, stub  # noqa: F401 - fixture reuse


# ---------------------------------------------------------------------------
# Engine: scope
# ---------------------------------------------------------------------------
def test_product_without_connection_is_out_of_scope():
    result = evaluate(Facts(has_data_connection=False), None)
    assert result.applicability is cc.CraApplicability.OUT_OF_SCOPE
    assert result.confidence is cc.Confidence.HIGH
    assert result.reasoning[0]["citation"] == "Article 2(1)"


def test_remote_data_processing_counts_as_connection():
    result = evaluate(Facts(has_data_connection=False, remote_data_processing=True), None)
    assert result.applicability is cc.CraApplicability.IN_SCOPE


@pytest.mark.parametrize(
    ("field", "article"),
    [
        ("excluded_mdr", "Article 2"),
        ("excluded_ivdr", "Article 2"),
        ("excluded_vehicles", "Article 2"),
        ("excluded_aviation", "Article 2"),
        ("excluded_marine", "Article 2"),
        ("excluded_spare_parts", "Article 2"),
        ("excluded_national_security", "Article 2"),
    ],
)
def test_declared_exclusions_take_the_product_out_of_scope(field, article):
    result = evaluate(Facts(**{field: True}), None)
    assert result.applicability is cc.CraApplicability.OUT_OF_SCOPE
    assert result.reasoning[0]["citation"] == article
    assert result.open_questions


def test_product_not_placed_on_eu_market_is_out_of_scope():
    result = evaluate(Facts(placed_on_eu_market=False), None)
    assert result.applicability is cc.CraApplicability.OUT_OF_SCOPE
    assert "Article 2(1)" in result.reasoning[0]["citation"]


def test_unmonetised_foss_is_out_of_scope_and_mentions_steward_regime():
    result = evaluate(Facts(foss_not_monetised=True, commercial_activity=False), None)
    assert result.applicability is cc.CraApplicability.OUT_OF_SCOPE
    assert "Article 24" in result.reasoning[0]["citation"]
    assert result.confidence is cc.Confidence.MEDIUM


def test_importer_role_keeps_product_in_scope_but_flags_obligations():
    result = evaluate(Facts(economic_operator_role="importer"), None)
    assert result.applicability is cc.CraApplicability.IN_SCOPE
    rules = {item["rule"]: item for item in result.reasoning}
    assert rules["operator.role"]["citation"] == "Article 17, Article 18"
    assert any("manufacturer of record" in question for question in result.open_questions)


# ---------------------------------------------------------------------------
# Engine: classification and conformity route
# ---------------------------------------------------------------------------
def _category(annex: str, annex_class: str | None, name: str = "Test category") -> cc.CraProductCategory:  # type: ignore[name-defined]
    from app.models.compliance import CraProductCategory

    return CraProductCategory(
        code=f"test.{annex}.{annex_class}",
        annex=annex,
        annex_class=annex_class,
        item_number=1,
        name=name,
        keywords=[],
        source_url=cc.SOURCE_URL,
        document_version=cc.DOCUMENT_VERSION,
        last_verified_at=cc.VERIFIED_AT,
    )


def test_default_product_uses_internal_control():
    result = evaluate(Facts(), None)
    assert result.classification is cc.CraClassification.DEFAULT
    assert result.conformity_route is cc.ConformityRoute.INTERNAL_CONTROL
    assert result.reasoning[-1]["citation"] == "Article 32(1)"


def test_class_i_without_harmonised_standards_requires_eu_type_examination():
    result = evaluate(Facts(harmonised_standards_applied=False), _category("III", "I"))
    assert result.classification is cc.CraClassification.IMPORTANT_CLASS_I
    assert result.conformity_route is cc.ConformityRoute.EU_TYPE_EXAMINATION
    assert result.reasoning[-1]["citation"] == "Article 32(2)"


def test_class_i_with_harmonised_standards_may_self_assess():
    result = evaluate(Facts(harmonised_standards_applied=True), _category("III", "I"))
    assert result.conformity_route is cc.ConformityRoute.INTERNAL_CONTROL


def test_class_i_with_unknown_standards_position_records_missing_information():
    result = evaluate(Facts(harmonised_standards_applied=None), _category("III", "I"))
    assert result.conformity_route is cc.ConformityRoute.EU_TYPE_EXAMINATION
    assert any("harmonised standards" in item for item in result.missing_information)


def test_foss_class_i_with_public_documentation_may_self_assess():
    result = evaluate(
        Facts(foss_documentation_public=True, harmonised_standards_applied=False),
        _category("III", "I"),
    )
    assert result.conformity_route is cc.ConformityRoute.INTERNAL_CONTROL
    assert result.reasoning[-1]["citation"] == "Article 32(5)"


def test_class_ii_requires_eu_type_examination():
    result = evaluate(Facts(), _category("III", "II"))
    assert result.classification is cc.CraClassification.IMPORTANT_CLASS_II
    assert result.conformity_route is cc.ConformityRoute.EU_TYPE_EXAMINATION
    assert result.reasoning[-1]["citation"] == "Article 32(3)"


def test_annex_iv_product_is_critical_and_needs_a_certification_scheme():
    result = evaluate(Facts(), _category("IV", None))
    assert result.classification is cc.CraClassification.CRITICAL
    assert result.conformity_route is cc.ConformityRoute.CERTIFICATION_SCHEME
    assert result.reasoning[-1]["citation"] == "Article 32(4)"
    assert result.open_questions


def test_declared_category_text_is_only_ever_a_suggestion():
    from app.models.compliance import CraProductCategory

    candidate = CraProductCategory(
        code="annex3.i.3",
        annex="III",
        annex_class="I",
        item_number=3,
        name="Password managers",
        keywords=["password manager"],
        source_url=cc.SOURCE_URL,
        document_version=cc.DOCUMENT_VERSION,
        last_verified_at=cc.VERIFIED_AT,
    )
    result = evaluate(
        Facts(), None, declared_category_text="Enterprise password manager", candidate_categories=[candidate]
    )
    assert result.classification is cc.CraClassification.NEEDS_REVIEW
    assert result.conformity_route is cc.ConformityRoute.UNDETERMINED
    assert "Password managers" in result.reasoning[-2]["detail"]
    assert any("Decide whether" in question for question in result.open_questions)


# ---------------------------------------------------------------------------
# Category registry
# ---------------------------------------------------------------------------
def test_registry_is_seeded_verbatim_from_the_annexes(client):
    register(client, "registry@example.com")
    with SessionLocal() as db:
        assert cc.seed_categories(db) == 26
        assert cc.seed_categories(db) == 0
        db.commit()
        from app.models.compliance import CraProductCategory

        rows = db.query(CraProductCategory).all()
        assert len(rows) == 26
        identity = next(row for row in rows if row.code == "annex3.i.1")
        assert identity.name.startswith("Identity management systems and privileged access management")
        assert identity.source_url == "https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng"
        critical = [row.code for row in rows if row.annex == "IV"]
        assert critical == ["annex4.1", "annex4.2", "annex4.3"]


def test_categories_endpoint_returns_annex_data(user_client):
    client, _, headers = user_client
    response = client.get("/api/v1/cra/categories", headers=headers)
    assert response.status_code == 200, response.text
    rows = response.json()
    assert len(rows) == 26
    assert {row["annex"] for row in rows} == {"III", "IV"}
    assert all(row["source_url"] for row in rows)


# ---------------------------------------------------------------------------
# API: profile lifecycle
# ---------------------------------------------------------------------------
def _profile_payload(**overrides):
    payload = {
        "economic_operator_role": "manufacturer",
        "product_nature": "software",
        "has_data_connection": True,
        "placed_on_eu_market": True,
        "commercial_activity": True,
    }
    payload.update(overrides)
    return payload


def test_profile_requires_authentication(client):
    product_id = uuid.uuid4()
    assert client.get(f"/api/v1/products/{product_id}/cra-profile").status_code == 401


def test_profile_is_versioned_and_reviewed_by_a_human(client):
    payload = register(client, "screening@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers, name="Edge Gateway")

    created = client.post(
        f"/api/v1/products/{product['id']}/cra-profile",
        json=_profile_payload(),
        headers=headers,
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["applicability"] == "in_scope"
    assert body["classification"] == "default"
    assert body["conformity_route"] == "internal_control"
    assert body["review_status"] == "pending"
    assert body["source_url"].startswith("https://eur-lex.europa.eu/")

    second = client.post(
        f"/api/v1/products/{product['id']}/cra-profile",
        json=_profile_payload(excluded_spare_parts=True),
        headers=headers,
    ).json()
    assert second["version"] == 2
    assert second["applicability"] == "out_of_scope"

    page = client.get(f"/api/v1/products/{product['id']}/cra-profile", headers=headers).json()
    assert page["current"]["version"] == 2
    assert [row["version"] for row in page["history"]] == [2, 1]
    assert page["history"][1]["is_current"] is False
    assert "not a legal opinion" in page["disclaimer"]

    review = client.post(
        f"/api/v1/products/{product['id']}/cra-profile/review",
        json={"decision": "approved", "notes": "Checked against Annex III"},
        headers=headers,
    )
    assert review.status_code == 200, review.text
    assert review.json()["review_status"] == "approved"
    assert review.json()["reviewed_at"] is not None

    audit = client.get("/api/v1/audit-logs", headers=headers, params={"limit": 50}).json()
    actions = [item["action"] for item in audit["items"]]
    assert "cra.profile.created" in actions
    assert "cra.profile.approved" in actions


def test_classification_with_annex_category_is_recorded_with_its_citation(client):
    payload = register(client, "annex@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers, name="Identity Suite")
    category = next(
        row for row in client.get("/api/v1/cra/categories", headers=headers).json()
        if row["code"] == "annex3.ii.2"
    )

    body = client.post(
        f"/api/v1/products/{product['id']}/cra-profile",
        json=_profile_payload(category_id=category["id"], harmonised_standards_applied=False),
        headers=headers,
    ).json()
    assert body["classification"] == "important_class_ii"
    assert body["conformity_route"] == "eu_type_examination"
    assert body["category"]["code"] == "annex3.ii.2"
    citation = [item for item in body["reasoning"] if item["rule"] == "classification.category"][0]
    assert citation["citation"] == "Annex III, class II, item 2"


def test_unknown_category_id_is_rejected(client):
    payload = register(client, "badcat@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    response = client.post(
        f"/api/v1/products/{product['id']}/cra-profile",
        json=_profile_payload(category_id=str(uuid.uuid4())),
        headers=headers,
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_analyst_cannot_record_a_cra_profile(app, client):
    from fastapi.testclient import TestClient

    from tests.conftest import PASSWORD

    payload = register(client, "analyst-profile@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    invite = client.post(
        "/api/v1/organisations/members/invite",
        json={"email": "analyst2@example.com", "role": "security_analyst"},
        headers=headers,
    )
    assert invite.status_code == 201, invite.text

    with TestClient(app, raise_server_exceptions=False) as analyst_client:
        accepted = analyst_client.post(
            "/api/v1/auth/invitations/accept",
            json={
                "token": invite.json()["invite_token"],
                "password": PASSWORD,
                "full_name": "Security Analyst",
            },
        )
        assert accepted.status_code == 200, accepted.text
        analyst_headers = {"X-CSRF-Token": accepted.json()["csrf_token"]}

        assert analyst_client.get("/api/v1/products").status_code == 200
        response = analyst_client.post(
            f"/api/v1/products/{product['id']}/cra-profile",
            json=_profile_payload(),
            headers=analyst_headers,
        )
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "permission_denied"


def test_profile_is_tenant_isolated(client):
    first = register(client, "tenant-a@example.com", organisation="Tenant A")
    headers_a = csrf_headers(first)
    product = create_product(client, headers_a, name="Tenant A product")
    client.post(
        f"/api/v1/products/{product['id']}/cra-profile",
        json=_profile_payload(),
        headers=headers_a,
    )

    second = register(client, "tenant-b@example.com", organisation="Tenant B")
    headers_b = csrf_headers(second)
    assert client.get(f"/api/v1/products/{product['id']}/cra-profile", headers=headers_b).status_code == 404
    assert (
        client.post(
            f"/api/v1/products/{product['id']}/cra-profile",
            json=_profile_payload(),
            headers=headers_b,
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/v1/products/{product['id']}/cra-profile/review",
            json={"decision": "approved"},
            headers=headers_b,
        ).status_code
        == 404
    )


# ---------------------------------------------------------------------------
# Release gate
# ---------------------------------------------------------------------------
def test_release_policy_default_is_created_on_first_read(user_client):
    client, _, headers = user_client
    policies = client.get("/api/v1/release-policies", headers=headers).json()
    assert len(policies) == 1
    assert policies[0]["is_default"] is True
    assert policies[0]["require_sbom"] is True


def test_release_policy_crud_is_audited(user_client):
    client, _, headers = user_client
    created = client.post(
        "/api/v1/release-policies",
        json={"name": "Strict", "max_critical": 0, "max_high": 2, "max_kev": 0, "is_default": True},
        headers=headers,
    )
    assert created.status_code == 201, created.text
    policy = created.json()

    updated = client.patch(
        f"/api/v1/release-policies/{policy['id']}",
        json={"name": "Strict v2", "max_critical": 1, "max_high": 2, "max_kev": 0},
        headers=headers,
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["name"] == "Strict v2"

    policies = client.get("/api/v1/release-policies", headers=headers).json()
    assert [row["is_default"] for row in policies].count(True) == 1

    audit = client.get("/api/v1/audit-logs", headers=headers, params={"limit": 20}).json()
    actions = {item["action"] for item in audit["items"]}
    assert {"release_policy.created", "release_policy.updated"} <= actions


def test_release_is_blocked_without_an_sbom(client):
    payload = register(client, "gate-nosbom@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers, name="No SBOM")

    response = client.post(
        f"/api/v1/products/{product['id']}/release-assessments",
        json={"product_version": "1.0.0"},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["status"] == "blocked"
    checks = {check["key"]: check for check in body["checks"]}
    assert checks["sbom_present"]["status"] == "fail"
    assert "blocked" in body["summary"].lower()

    approve = client.post(
        f"/api/v1/release-assessments/{body['id']}/approve", json={}, headers=headers
    )
    assert approve.status_code == 422


def test_release_is_ready_then_approved_with_an_explicit_action(client):
    payload = register(client, "gate-ready@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers, name="Ready Product")
    upload_sbom(client, headers, product["id"], cyclonedx_document())

    # An unscanned SBOM cannot satisfy the default policy.
    blocked = client.post(
        f"/api/v1/products/{product['id']}/release-assessments",
        json={"product_version": "1.0.0"},
        headers=headers,
    ).json()
    assert blocked["status"] == "blocked"
    assert {c["key"]: c for c in blocked["checks"]}["sbom_scanned"]["status"] == "fail"

    from app.models.product import SBOM

    with SessionLocal() as db:
        sbom = db.query(SBOM).filter(SBOM.product_id == uuid.UUID(product["id"])).one()
        sbom.scanned_at = datetime.now(UTC)
        db.commit()

    ready = client.post(
        f"/api/v1/products/{product['id']}/release-assessments",
        json={"product_version": "1.0.0"},
        headers=headers,
    ).json()
    assert ready["status"] == "ready"
    assert ready["metrics"]["sbom_count"] == 1
    assert ready["metrics"]["critical"] == 0

    approved = client.post(
        f"/api/v1/release-assessments/{ready['id']}/approve",
        json={"notes": "Reviewed with the security manager"},
        headers=headers,
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    assert approved.json()["approved_at"] is not None

    listed = client.get("/api/v1/release-assessments", headers=headers).json()
    assert listed["total"] == 2
    assert {row["status"] for row in listed["items"]} == {"blocked", "approved"}
    assert all(row["product_name"] == "Ready Product" for row in listed["items"])


def test_stored_checks_are_not_rewritten_by_a_later_policy_change(client):
    payload = register(client, "gate-history@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers, name="History Product")

    assessment = client.post(
        f"/api/v1/products/{product['id']}/release-assessments",
        json={"product_version": "1.0.0"},
        headers=headers,
    ).json()
    assert assessment["status"] == "blocked"
    before = {check["key"]: check["status"] for check in assessment["checks"]}
    assert before["sbom_present"] == "fail"

    policy = client.get("/api/v1/release-policies", headers=headers).json()[0]
    updated = client.patch(
        f"/api/v1/release-policies/{policy['id']}",
        json={**policy, "require_sbom": False, "require_scanned_sbom": False},
        headers=headers,
    )
    assert updated.status_code == 200, updated.text

    stored = client.get(
        f"/api/v1/products/{product['id']}/release-assessments", headers=headers
    ).json()[0]
    assert stored["id"] == assessment["id"]
    assert {check["key"]: check["status"] for check in stored["checks"]} == before
    assert stored["status"] == "blocked"

    # The next evaluation uses the new policy, which is the point of keeping both.
    fresh = client.post(
        f"/api/v1/products/{product['id']}/release-assessments",
        json={"product_version": "1.0.0"},
        headers=headers,
    ).json()
    assert fresh["status"] != "blocked"


def test_known_exploited_finding_blocks_the_release(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    response = client.post(
        "/api/v1/vulnerabilities/sync",
        json={"sbom_id": sbom["id"], "include_nvd": True},
        headers=headers,
    )
    assert response.status_code == 200, response.text

    assessment = client.post(
        f"/api/v1/products/{product['id']}/release-assessments",
        json={"product_version": "1.0.0"},
        headers=headers,
    ).json()
    assert assessment["status"] == "blocked"
    checks = {check["key"]: check for check in assessment["checks"]}
    assert checks["kev_findings"]["status"] == "fail"
    assert checks["kev_findings"]["detail"].startswith("1 open finding")
    assert assessment["metrics"]["kev"] == 1


def test_overdue_remediation_blocks_when_the_policy_requires_it(client, stub):  # noqa: F811
    headers, product, sbom = _prepare(client)
    client.post(
        "/api/v1/vulnerabilities/sync",
        json={"sbom_id": sbom["id"], "include_nvd": True},
        headers=headers,
    )
    client.post(f"/api/v1/products/{product['id']}/remediation/backfill", headers=headers)

    policy = client.post(
        "/api/v1/release-policies",
        json={
            "name": "Deadline policy",
            "is_default": True,
            "max_critical": 10,
            "max_high": 10,
            "max_kev": 10,
            "require_no_overdue_remediation": True,
        },
        headers=headers,
    ).json()

    with SessionLocal() as db:
        task = db.query(RemediationTask).filter(
            RemediationTask.product_id == uuid.UUID(product["id"])
        ).first()
        assert task is not None
        task.due_date = datetime.now(UTC) - timedelta(days=3)
        db.commit()

    assessment = client.post(
        f"/api/v1/products/{product['id']}/release-assessments",
        json={"product_version": "1.0.0", "policy_id": policy["id"]},
        headers=headers,
    ).json()
    checks = {check["key"]: check for check in assessment["checks"]}
    assert checks["overdue_remediation"]["status"] == "fail"
    assert assessment["metrics"]["overdue_remediation"] == 1


def test_accepted_risks_are_recorded_only_when_the_gate_warns(client):
    payload = register(client, "gate-risks@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers, name="Risk Product")
    upload_sbom(client, headers, product["id"], cyclonedx_document())
    with SessionLocal() as db:
        from app.models.product import SBOM

        sbom = db.query(SBOM).filter(SBOM.product_id == uuid.UUID(product["id"])).one()
        sbom.scanned_at = datetime.now(UTC)
        db.commit()

    body = client.post(
        f"/api/v1/products/{product['id']}/release-assessments",
        json={
            "product_version": "1.0.0",
            "accepted_risks": [{"id": "RISK-1", "reason": "Compensating control documented"}],
        },
        headers=headers,
    ).json()
    assert body["status"] == "ready_with_accepted_risks"
    assert body["accepted_risks"][0]["id"] == "RISK-1"


def test_reviewer_check_tracks_the_cra_screening(client):
    payload = register(client, "gate-reviewer@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers, name="Reviewer Product")

    def reviewer_check():
        assessment = client.post(
            f"/api/v1/products/{product['id']}/release-assessments",
            json={"product_version": "1.0.0"},
            headers=headers,
        ).json()
        return {check["key"]: check for check in assessment["checks"]}["reviewer_approval"]

    assert reviewer_check()["status"] == "warn"
    assert "No CRA applicability screening" in reviewer_check()["detail"]

    client.post(
        f"/api/v1/products/{product['id']}/cra-profile",
        json=_profile_payload(),
        headers=headers,
    )
    pending = reviewer_check()
    assert pending["status"] == "warn"
    assert "pending" in pending["detail"]

    client.post(
        f"/api/v1/products/{product['id']}/cra-profile/review",
        json={"decision": "approved", "notes": "Confirmed"},
        headers=headers,
    )
    approved = reviewer_check()
    assert approved["status"] == "pass"
    assert "approved" in approved["detail"]


def test_release_assessment_is_tenant_isolated(client):
    first = register(client, "rel-a@example.com", organisation="Rel A")
    headers_a = csrf_headers(first)
    product = create_product(client, headers_a, name="Rel product")
    assessment = client.post(
        f"/api/v1/products/{product['id']}/release-assessments",
        json={"product_version": "1.0.0"},
        headers=headers_a,
    ).json()

    second = register(client, "rel-b@example.com", organisation="Rel B")
    headers_b = csrf_headers(second)
    assert client.get("/api/v1/release-assessments", headers=headers_b).json()["total"] == 0
    assert (
        client.post(f"/api/v1/release-assessments/{assessment['id']}/approve", json={}, headers=headers_b).status_code
        == 404
    )


def test_vulnerability_enum_sanity():
    """Guard against a silently renamed severity that the gate filters on."""
    assert Severity.CRITICAL.value == "critical"
    assert Vulnerability.__tablename__ == "vulnerabilities"
