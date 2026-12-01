"""Security tests: headers, upload hardening, input handling and persistence."""

from __future__ import annotations

import uuid

from app.core.config import settings
from app.db.session import SessionLocal
from app.models.product import Product
from tests.conftest import create_product, csrf_headers, cyclonedx_document, register, upload_sbom


def test_security_headers_present(client):
    response = client.get("/health")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"
    assert "default-src 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Request-Id"]


def test_error_responses_do_not_leak_internals(client):
    response = client.get("/api/v1/products")
    assert response.status_code == 401
    body = response.json()
    assert body["error"]["code"] == "unauthenticated"
    assert "Traceback" not in response.text
    assert "sqlalchemy" not in response.text.lower()


def test_upload_size_limit_enforced(client):
    payload = register(client, "size@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    original = settings.max_upload_mb
    settings.max_upload_mb = 1
    try:
        oversized = cyclonedx_document() + b" " * (2 * 1024 * 1024)
        response = client.post(
            "/api/v1/sboms/upload",
            files={"file": ("bom.json", oversized, "application/json")},
            data={"product_id": product["id"]},
            headers=headers,
        )
    finally:
        settings.max_upload_mb = original
    assert response.status_code in {400, 413}
    assert response.json()["error"]["code"] in {"upload_too_large", "upload_rejected"}


def test_path_traversal_filename_is_neutralised(client):
    payload = register(client, "traversal@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    response = client.post(
        "/api/v1/sboms/upload",
        files={"file": ("../../../../etc/passwd.json", cyclonedx_document(), "application/json")},
        data={"product_id": product["id"]},
        headers=headers,
    )
    assert response.status_code == 201
    assert ".." not in (response.json()["filename"] or "")
    assert "/" not in (response.json()["filename"] or "")


def test_sql_injection_attempt_is_parameterised(client):
    payload = register(client, "sqli@example.com")
    headers = csrf_headers(payload)
    create_product(client, headers, name="Safe Product")
    attack = "'; DROP TABLE products; --"
    response = client.get("/api/v1/products", params={"q": attack})
    assert response.status_code == 200
    assert response.json()["total"] == 0
    # The table still exists and is queryable.
    assert client.get("/api/v1/products").status_code == 200


def test_stored_payloads_are_not_rendered_as_html(client):
    payload = register(client, "xss@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers, name="<script>alert(1)</script>")
    fetched = client.get(f"/api/v1/products/{product['id']}")
    assert fetched.status_code == 200
    assert fetched.headers["content-type"].startswith("application/json")
    assert fetched.headers["X-Content-Type-Options"] == "nosniff"


def test_unauthenticated_access_denied(client):
    for path in (
        "/api/v1/products",
        "/api/v1/sboms",
        "/api/v1/vulnerabilities",
        "/api/v1/assessments",
        "/api/v1/vex",
        "/api/v1/evidence",
        "/api/v1/incidents",
        "/api/v1/reports",
        "/api/v1/audit-logs",
        "/api/v1/dashboard/overview",
    ):
        assert client.get(path).status_code == 401, path


def test_audit_log_is_append_only(client):
    payload = register(client, "audit@example.com")
    headers = csrf_headers(payload)
    create_product(client, headers)
    logs = client.get("/api/v1/audit-logs").json()
    assert logs["total"] >= 1
    # There is no API surface to modify or delete audit entries.
    entry_id = logs["items"][0]["id"]
    assert client.delete(f"/api/v1/audit-logs/{entry_id}", headers=headers).status_code in {404, 405}


def test_sbom_generation_tool_status_reported(client):
    register(client, "tools@example.com")
    tools = client.get("/api/v1/sboms/tools").json()
    assert {tool["name"] for tool in tools} == {"syft", "cdxgen"}
    for tool in tools:
        assert "install_hint" in tool
        assert isinstance(tool["available"], bool)


def test_generation_outside_workspace_rejected(client):
    payload = register(client, "gen@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    response = client.post(
        f"/api/v1/sboms/generate?product_id={product['id']}",
        json={"tool": "syft", "target_type": "directory", "target": "/etc"},
        headers=headers,
    )
    # Either the tool is missing or the path is refused; both are safe outcomes
    # and neither may return a generated SBOM.
    assert response.status_code == 422
    assert response.json()["error"]["code"] in {"generation_failed", "validation_error"}


def test_data_persists_across_app_restart(app, client):
    """TEST 12: data written through the API survives a fresh client/session."""
    from fastapi.testclient import TestClient

    payload = register(client, "persist@example.com", organisation="Persist Org")
    headers = csrf_headers(payload)
    product = create_product(client, headers, name="Persistent Product")
    sbom = upload_sbom(client, headers, product["id"], cyclonedx_document())

    with SessionLocal() as db:
        stored = db.get(Product, uuid.UUID(product["id"]))
        assert stored is not None
        assert stored.name == "Persistent Product"

    with TestClient(app, raise_server_exceptions=False) as restarted:
        login = restarted.post(
            "/api/v1/auth/login",
            json={"email": "persist@example.com", "password": "Str0ngPassw0rd!"},
        )
        assert login.status_code == 200
        products = restarted.get("/api/v1/products").json()
        assert products["total"] == 1
        assert products["items"][0]["id"] == product["id"]
        assert restarted.get(f"/api/v1/sboms/{sbom['id']}").status_code == 200


def test_offline_flag_is_surfaced(client):
    meta = client.get("/api/v1/meta").json()
    assert "offline_mode" in meta["capabilities"]
    assert meta["capabilities"]["paid_api_required"] is False
    integrations = client.get("/api/v1/integrations")
    # Unauthenticated integration listing is refused.
    assert integrations.status_code == 401


def test_auth_endpoints_are_rate_limited(app, client, monkeypatch):
    """A burst of login attempts is refused with 429 and a Retry-After header."""
    from app.core.config import settings
    from app.main import limiter

    monkeypatch.setattr(settings, "rate_limit_enabled", True)
    monkeypatch.setattr(settings, "auth_rate_limit_requests", 3)
    limiter._hits.clear()
    try:
        statuses = [
            client.post(
                "/api/v1/auth/login",
                json={"email": "nobody@example.com", "password": "WrongPassword1!"},
            ).status_code
            for _ in range(4)
        ]
        assert statuses[:3] == [401, 401, 401]
        blocked = client.post(
            "/api/v1/auth/login",
            json={"email": "nobody@example.com", "password": "WrongPassword1!"},
        )
        assert blocked.status_code == 429
        assert blocked.json()["error"]["code"] == "rate_limited"
        assert int(blocked.headers["Retry-After"]) > 0
    finally:
        limiter._hits.clear()
