"""Tests 1, 11 and authentication/authorisation security checks."""

from __future__ import annotations

from tests.conftest import PASSWORD, csrf_headers, register


def test_register_creates_organisation_and_login(client):
    payload = register(client, "founder@example.com", organisation="Founder GmbH")
    assert payload["organisation"]["name"] == "Founder GmbH"
    assert payload["role"] == "org_admin"

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["email"] == "founder@example.com"
    assert me.json()["organisation"]["name"] == "Founder GmbH"

    client.post("/api/v1/auth/logout", headers=csrf_headers(payload))
    assert client.get("/api/v1/auth/me").status_code == 401

    login = client.post(
        "/api/v1/auth/login", json={"email": "founder@example.com", "password": PASSWORD}
    )
    assert login.status_code == 200
    assert login.json()["user"]["email"] == "founder@example.com"


def test_password_policy_and_duplicate_registration(client):
    weak = client.post(
        "/api/v1/auth/register",
        json={"email": "weak@example.com", "password": "short", "full_name": "Weak User"},
    )
    assert weak.status_code == 422

    register(client, "dupe@example.com")
    duplicate = client.post(
        "/api/v1/auth/register",
        json={"email": "dupe@example.com", "password": PASSWORD, "full_name": "Dupe"},
    )
    assert duplicate.status_code == 409


def test_login_with_unknown_email_is_rejected_not_crashed(client):
    response = client.post(
        "/api/v1/auth/login", json={"email": "ghost@example.com", "password": "WrongPassword1"}
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"


def test_login_lockout_after_repeated_failures(client):
    register(client, "lock@example.com")
    for _ in range(5):
        response = client.post(
            "/api/v1/auth/login", json={"email": "lock@example.com", "password": "WrongPassword1"}
        )
        assert response.status_code == 401
    locked = client.post(
        "/api/v1/auth/login", json={"email": "lock@example.com", "password": PASSWORD}
    )
    assert locked.status_code == 401
    assert "locked" in locked.json()["error"]["message"].lower()


def test_csrf_required_for_cookie_authenticated_writes(client):
    payload = register(client, "csrf@example.com")
    response = client.post("/api/v1/products", json={"name": "No CSRF", "version": "1.0.0"})
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "permission_denied"

    ok = client.post(
        "/api/v1/products",
        json={"name": "With CSRF", "version": "1.0.0"},
        headers=csrf_headers(payload),
    )
    assert ok.status_code == 201


def test_password_reset_flow(client):
    register(client, "reset@example.com")
    response = client.post("/api/v1/auth/password/reset/request", json={"email": "reset@example.com"})
    assert response.status_code == 200
    message = response.json()["message"]
    token = message.split("reset token: ")[1]
    confirm = client.post(
        "/api/v1/auth/password/reset/confirm",
        json={"token": token, "new_password": "N3wStrongPassw0rd!"},
    )
    assert confirm.status_code == 200
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "reset@example.com", "password": "N3wStrongPassw0rd!"},
    )
    assert login.status_code == 200


def test_cross_tenant_access_is_denied(app, client):
    """TEST 11: a user from organisation B cannot read or mutate organisation A data."""
    from fastapi.testclient import TestClient

    from tests.conftest import create_product, upload_sbom, cyclonedx_document

    owner = register(client, "owner-a@example.com", organisation="Tenant A")
    owner_headers = csrf_headers(owner)
    product = create_product(client, owner_headers, name="Tenant A Product")
    sbom = upload_sbom(client, owner_headers, product["id"], cyclonedx_document())

    with TestClient(app, raise_server_exceptions=False) as other:
        attacker = register(other, "attacker@example.com", organisation="Tenant B")
        attacker_headers = csrf_headers(attacker)

        # Reading another tenant's product must look like a 404, not a 403 that
        # would confirm existence.
        assert other.get(f"/api/v1/products/{product['id']}").status_code == 404
        assert other.get(f"/api/v1/sboms/{sbom['id']}").status_code == 404
        assert other.get(f"/api/v1/sboms/{sbom['id']}/components").status_code == 404
        assert other.get(f"/api/v1/sboms/{sbom['id']}/download").status_code == 404
        assert other.patch(
            f"/api/v1/products/{product['id']}", json={"name": "hijacked"}, headers=attacker_headers
        ).status_code == 404
        assert other.delete(f"/api/v1/products/{product['id']}", headers=attacker_headers).status_code == 404

        # Explicitly requesting the other tenant via header is refused.
        spoofed = other.get(
            "/api/v1/products", headers={"X-Org-Id": owner["organisation"]["id"]}
        )
        assert spoofed.status_code == 403
        assert spoofed.json()["error"]["code"] == "tenant_access_denied"

        # The other tenant's product list is empty.
        assert other.get("/api/v1/products").json()["total"] == 0


def test_viewer_role_cannot_write(app, client):
    from fastapi.testclient import TestClient

    owner = register(client, "admin@example.com", organisation="RBAC Org")
    headers = csrf_headers(owner)

    with TestClient(app, raise_server_exceptions=False) as viewer_client:
        invite = client.post(
            "/api/v1/organisations/members/invite",
            json={"email": "viewer@example.com", "role": "viewer"},
            headers=headers,
        )
        assert invite.status_code == 201
        token = invite.json()["invite_token"]
        accepted = viewer_client.post(
            "/api/v1/auth/invitations/accept",
            json={"token": token, "password": PASSWORD, "full_name": "View Only"},
        )
        assert accepted.status_code == 200
        viewer_headers = {"X-CSRF-Token": accepted.json()["csrf_token"]}

        assert viewer_client.get("/api/v1/products").status_code == 200
        denied = viewer_client.post(
            "/api/v1/products", json={"name": "Nope", "version": "1.0.0"}, headers=viewer_headers
        )
        assert denied.status_code == 403

        audit_denied = viewer_client.get("/api/v1/audit-logs")
        assert audit_denied.status_code == 403
