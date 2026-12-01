"""Test configuration.

Environment variables are set before the application package is imported so
that settings, the engine and the storage roots point at a throw-away
directory.  No network access is required by the suite.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

TEST_ROOT = Path(tempfile.mkdtemp(prefix="cra-compass-tests-"))
# Set TEST_DATABASE_URL (e.g. a PostgreSQL service in CI) to run the same suite
# against a different dialect; the throw-away SQLite file is the default.
DATABASE_URL = os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{TEST_ROOT / 'test.db'}"
os.environ.update(
    {
        "ENVIRONMENT": "test",
        "DEBUG": "false",
        "DATABASE_URL": DATABASE_URL,
        "STORAGE_DIR": str(TEST_ROOT / "storage"),
        "WORKSPACE_DIR": str(TEST_ROOT / "workspace"),
        "RATE_LIMIT_ENABLED": "false",
        "SECRET_KEY": "test-secret-key-that-is-long-enough-for-hs256",
        "EMAIL_ENABLED": "false",
        "OFFLINE_MODE": "false",
    }
)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import delete  # noqa: E402

from app.db.base import Base  # noqa: E402
from app.db.session import SessionLocal, engine  # noqa: E402
from app.main import app as fastapi_app  # noqa: E402
from app.models import *  # noqa: E402,F401,F403
from app.services.cra_requirements import seed_requirements  # noqa: E402

PASSWORD = "Str0ngPassw0rd!"


@pytest.fixture(scope="session", autouse=True)
def _create_schema():
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        seed_requirements(db)
        db.commit()
    yield


@pytest.fixture(autouse=True)
def _clean_tables(_create_schema):
    yield
    with SessionLocal() as db:
        for table in reversed(Base.metadata.sorted_tables):
            db.execute(delete(table))
        db.commit()


@pytest.fixture
def app():
    return fastapi_app


@pytest.fixture
def client() -> TestClient:
    with TestClient(fastapi_app, raise_server_exceptions=False) as test_client:
        yield test_client


def register(client: TestClient, email: str, *, organisation: str | None = None,
             full_name: str = "Test User") -> dict:
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": PASSWORD,
            "full_name": full_name,
            "organisation_name": organisation or f"{full_name} Org",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def csrf_headers(payload: dict) -> dict[str, str]:
    return {"X-CSRF-Token": payload["csrf_token"]}


@pytest.fixture
def user_client(client: TestClient) -> tuple[TestClient, dict, dict[str, str]]:
    payload = register(client, "owner@example.com", organisation="Owner Org")
    return client, payload, csrf_headers(payload)


def create_product(client: TestClient, headers: dict, name: str = "Widget") -> dict:
    response = client.post(
        "/api/v1/products",
        json={"name": name, "version": "1.0.0", "manufacturer": "Acme"},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    return response.json()


def cyclonedx_document(components: list[dict] | None = None) -> bytes:
    import json

    components = components or [
        {
            "type": "library",
            "bom-ref": "pkg:pypi/django@3.2.0",
            "name": "django",
            "version": "3.2.0",
            "purl": "pkg:pypi/django@3.2.0",
            "licenses": [{"license": {"id": "BSD-3-Clause"}}],
        }
    ]
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:test",
            "metadata": {
                "tools": {"components": [{"name": "pytest", "version": "1.0"}]},
                "component": {"bom-ref": "root", "name": "app", "version": "1.0"},
            },
            "components": components,
            "dependencies": [{"ref": "root", "dependsOn": [components[0]["bom-ref"]]}],
        }
    ).encode()


def upload_sbom(client: TestClient, headers: dict, product_id: str, data: bytes,
                filename: str = "bom.json") -> dict:
    response = client.post(
        "/api/v1/sboms/upload",
        files={"file": (filename, data, "application/json")},
        data={"product_id": product_id},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    return response.json()
