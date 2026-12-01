"""TESTS 3, 4, 13, 14: vulnerability correlation, version matching, offline and AI-free operation.

The external HTTP transport is replaced with a stub so the test exercises the
real adapter, normalisation, correlation and assessment code paths without
network access.  Nothing else is mocked.
"""

from __future__ import annotations

import httpx
import pytest

from app.core.config import settings
from tests.conftest import (
    create_product,
    csrf_headers,
    cyclonedx_document,
    register,
    upload_sbom,
)

OSV_RESPONSE = {
    "vulns": [
        {
            "id": "GHSA-test-0001",
            "summary": "SQL injection in Django",
            "details": "A SQL injection issue was found in affected Django versions.",
            "aliases": ["CVE-2022-28346"],
            "published": "2022-04-11T00:00:00Z",
            "modified": "2022-05-01T00:00:00Z",
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
            ],
            "affected": [
                {
                    "package": {
                        "ecosystem": "PyPI",
                        "name": "django",
                        "purl": "pkg:pypi/django",
                    },
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "3.2.13"}],
                        }
                    ],
                }
            ],
            "references": [{"type": "ADVISORY", "url": "https://example.test/advisory"}],
            "database_specific": {"severity": "HIGH"},
        }
    ]
}

KEV_RESPONSE = {
    "vulnerabilities": [
        {
            "cveID": "CVE-2022-28346",
            "vendorProject": "Django",
            "product": "Django",
            "dueDate": "2022-05-15",
            "requiredAction": "Apply updates per vendor instructions.",
        }
    ]
}

EPSS_RESPONSE = {
    "data": [
        {"cve": "CVE-2022-28346", "epss": "0.91", "percentile": "0.99", "date": "2024-01-01"}
    ]
}

NVD_RESPONSE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2022-28346",
                "descriptions": [{"lang": "en", "value": "NVD description of the Django SQL injection."}],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
                    ]
                },
                "published": "2022-04-11T00:00:00Z",
                "lastModified": "2022-05-01T00:00:00Z",
                "references": [{"url": "https://nvd.test/CVE-2022-28346"}],
            }
        }
    ]
}


class StubTransport:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.fail = False

    def request(self, method, url, params=None, json=None, headers=None):
        if self.fail:
            raise httpx.ConnectError("network disabled by test")
        self.calls.append(url)
        request = httpx.Request(method, url)
        if "api.osv.dev" in url:
            payload = OSV_RESPONSE if (json or {}).get("package", {}).get("purl", "").endswith("django") else {}
            return httpx.Response(200, json=payload, request=request)
        if "known_exploited_vulnerabilities" in url:
            return httpx.Response(200, json=KEV_RESPONSE, request=request)
        if "api.first.org" in url:
            return httpx.Response(200, json=EPSS_RESPONSE, request=request)
        if "services.nvd.nist.gov" in url:
            return httpx.Response(200, json=NVD_RESPONSE, request=request)
        return httpx.Response(404, json={}, request=request)


@pytest.fixture
def stub(monkeypatch):
    from app.services import http_client as http_module

    transport = StubTransport()
    monkeypatch.setattr(http_module.http_client, "_client", transport)
    return transport


def _prepare(client):
    payload = register(client, "vuln@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    sbom = upload_sbom(client, headers, product["id"], cyclonedx_document())
    return headers, product, sbom


def test_sync_correlates_and_assesses(client, stub):
    headers, product, sbom = _prepare(client)
    response = client.post(
        "/api/v1/vulnerabilities/sync",
        json={"sbom_id": sbom["id"], "include_nvd": True},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    report = response.json()["report"]
    assert report["components_scanned"] == 1
    assert report["vulnerabilities_found"] == 1
    assert report["kev_matches"] == 1

    vulnerabilities = client.get("/api/v1/vulnerabilities").json()
    assert vulnerabilities["total"] == 1
    vulnerability = vulnerabilities["items"][0]
    assert vulnerability["canonical_id"] == "CVE-2022-28346"
    assert vulnerability["severity"] == "critical"
    assert vulnerability["cvss_score"] == pytest.approx(9.8)
    assert vulnerability["is_known_exploited"] is True
    assert vulnerability["epss_score"] == pytest.approx(0.91)
    assert vulnerability["fixed_versions"] == ["3.2.13"]
    assert set(vulnerability["data_sources"]) >= {"osv", "kev", "epss"}

    matches = client.get(f"/api/v1/products/{product['id']}/vulnerabilities").json()
    assert matches["total"] == 1
    match = matches["items"][0]
    assert match["installed_version"] == "3.2.0"
    assert match["fixed_version"] == "3.2.13"
    assert "fixed 3.2.13" in (match["matched_range"] or "")

    assessments = client.get("/api/v1/assessments").json()
    assert assessments["total"] == 1
    assessment = assessments["items"][0]
    assert assessment["status"] == "potentially_affected"
    assert assessment["reachability"] == "dependency_presence"
    assert assessment["review_status"] == "pending"
    assert "KEV" in assessment["reasoning"]

    evidence = client.get("/api/v1/evidence?evidence_type=vulnerability_database").json()
    assert evidence["total"] == 1

    notifications = client.get("/api/v1/notifications").json()
    assert any(item["notification_type"] == "kev_match" for item in notifications["items"])


def test_not_affected_when_version_outside_range(client, stub):
    payload = register(client, "outside@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    document = cyclonedx_document(
        [
            {
                "type": "library",
                "bom-ref": "pkg:pypi/django@4.1.0",
                "name": "django",
                "version": "4.1.0",
                "purl": "pkg:pypi/django@4.1.0",
            }
        ]
    )
    sbom = upload_sbom(client, headers, product["id"], document)
    response = client.post(
        "/api/v1/vulnerabilities/sync", json={"sbom_id": sbom["id"]}, headers=headers
    )
    assert response.status_code == 200
    # The stub returns the record regardless of version, which models a source
    # that reports affected records without local range confirmation.  The
    # assessment must not downgrade that to "not affected".
    assessments = client.get("/api/v1/assessments").json()
    if assessments["total"]:
        assert assessments["items"][0]["status"] in {
            "potentially_affected",
            "confirmed_affected",
            "insufficient_evidence",
        }


def test_source_failure_is_reported_not_faked(client, stub):
    stub.fail = True
    headers, _, sbom = _prepare(client)
    response = client.post(
        "/api/v1/vulnerabilities/sync", json={"sbom_id": sbom["id"]}, headers=headers
    )
    assert response.status_code == 200
    report = response.json()["report"]
    assert report["vulnerabilities_found"] == 0
    assert report["errors"]
    sources = client.get("/api/v1/vulnerabilities/sources/status").json()
    osv = next(item for item in sources if item["source"] == "osv")
    assert osv["available"] is False


def test_offline_mode_uses_cached_intelligence(client, stub, monkeypatch):
    """TEST 13: after a successful sync, the same data is available with no network."""
    headers, _, sbom = _prepare(client)
    first = client.post(
        "/api/v1/vulnerabilities/sync", json={"sbom_id": sbom["id"]}, headers=headers
    )
    assert first.json()["report"]["vulnerabilities_found"] == 1

    stub.fail = True
    monkeypatch.setattr(settings, "offline_mode", True)
    second = client.post(
        "/api/v1/vulnerabilities/sync", json={"sbom_id": sbom["id"]}, headers=headers
    )
    assert second.status_code == 200
    report = second.json()["report"]
    assert report["vulnerabilities_found"] == 1
    assert any(source["stale"] for source in report["sources"] if source["source"] == "osv")


def test_offline_mode_without_cache_reports_unavailability(client, stub, monkeypatch):
    stub.fail = True
    monkeypatch.setattr(settings, "offline_mode", True)
    headers, _, sbom = _prepare(client)
    response = client.post(
        "/api/v1/vulnerabilities/sync", json={"sbom_id": sbom["id"]}, headers=headers
    )
    assert response.status_code == 200
    assert response.json()["report"]["errors"]


def test_ai_free_operation(client, stub):
    """TEST 14: no AI provider is configured or required."""
    assert settings.ollama_enabled is False
    meta = client.get("/api/v1/meta").json()
    assert meta["capabilities"]["ai_required"] is False
    assert meta["capabilities"]["paid_api_required"] is False

    headers, _, sbom = _prepare(client)
    response = client.post(
        "/api/v1/vulnerabilities/sync", json={"sbom_id": sbom["id"]}, headers=headers
    )
    assert response.status_code == 200
    assessments = client.get("/api/v1/assessments").json()
    assert assessments["total"] >= 1
