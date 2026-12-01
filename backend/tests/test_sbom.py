"""TEST 2: product creation, SBOM upload and parsing across all supported formats."""

from __future__ import annotations

import json

import pytest

from tests.conftest import (
    create_product,
    csrf_headers,
    cyclonedx_document,
    register,
    upload_sbom,
)

SPDX_JSON = {
    "spdxVersion": "SPDX-2.3",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "app",
    "documentNamespace": "urn:uuid:spdx-test",
    "creationInfo": {"created": "2024-01-01T00:00:00Z", "creators": ["Tool: cdxgen-9.0"]},
    "packages": [
        {
            "SPDXID": "SPDXRef-p1",
            "name": "log4j-core",
            "versionInfo": "2.14.1",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
                }
            ],
            "licenseConcluded": "Apache-2.0",
        }
    ],
    "relationships": [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-p1",
        }
    ],
}

SPDX_TAG_VALUE = b"""SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentNamespace: http://spdx.org/spdxdocs/tag-value-test
Creator: Tool: syft-1.0
Created: 2024-01-01T00:00:00Z

PackageName: requests
SPDXID: SPDXRef-Package-requests
PackageVersion: 2.31.0
PackageLicenseDeclared: Apache-2.0
ExternalRef: PACKAGE-MANAGER purl pkg:pypi/requests@2.31.0
PackageChecksum: SHA256: abcdef
"""

CYCLONEDX_XML = b"""<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1" serialNumber="urn:uuid:xml-test">
  <metadata>
    <tools><tool><name>syft</name><version>1.2.3</version></tool></tools>
  </metadata>
  <components>
    <component type="library" bom-ref="pkg:pypi/flask@2.0.0">
      <name>flask</name>
      <version>2.0.0</version>
      <purl>pkg:pypi/flask@2.0.0</purl>
      <licenses><license><id>BSD-3-Clause</id></license></licenses>
    </component>
  </components>
</bom>
"""


def test_product_lifecycle(client):
    payload = register(client, "pm@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers, name="Lifecycle")
    assert product["sbom_count"] == 0

    updated = client.patch(
        f"/api/v1/products/{product['id']}",
        json={"description": "Updated description", "operating_systems": ["linux", "windows"]},
        headers=headers,
    )
    assert updated.status_code == 200
    assert updated.json()["operating_systems"] == ["linux", "windows"]

    version = client.post(
        f"/api/v1/products/{product['id']}/versions",
        json={"version": "1.1.0", "is_current": True},
        headers=headers,
    )
    assert version.status_code == 201

    history = client.get(f"/api/v1/products/{product['id']}/history")
    assert history.status_code == 200
    assert any(entry["action"] == "product.updated" for entry in history.json())

    archived = client.post(f"/api/v1/products/{product['id']}/archive", headers=headers)
    assert archived.json()["status"] == "archived"

    deleted = client.delete(f"/api/v1/products/{product['id']}", headers=headers)
    assert deleted.status_code == 200
    assert client.get(f"/api/v1/products/{product['id']}").status_code == 404


def test_duplicate_product_rejected(client):
    payload = register(client, "dupe-product@example.com")
    headers = csrf_headers(payload)
    create_product(client, headers, name="Same")
    duplicate = client.post(
        "/api/v1/products", json={"name": "Same", "version": "1.0.0"}, headers=headers
    )
    assert duplicate.status_code == 409


def test_cyclonedx_json_upload_and_components(client):
    payload = register(client, "cdx@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    sbom = upload_sbom(client, headers, product["id"], cyclonedx_document())
    assert sbom["format"] == "cyclonedx-json"
    assert sbom["component_count"] == 1
    assert len(sbom["sha256"]) == 64

    components = client.get(f"/api/v1/sboms/{sbom['id']}/components").json()
    assert components["total"] == 1
    component = components["items"][0]
    assert component["name"] == "django"
    assert component["ecosystem"] == "pypi"
    assert component["licenses"] == ["BSD-3-Clause"]
    assert component["is_direct"] is True


def test_cyclonedx_xml_upload(client):
    payload = register(client, "cdxxml@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    sbom = upload_sbom(client, headers, product["id"], CYCLONEDX_XML, filename="bom.xml")
    assert sbom["format"] == "cyclonedx-xml"
    assert sbom["tool"] == "syft"
    components = client.get(f"/api/v1/sboms/{sbom['id']}/components").json()
    assert components["items"][0]["purl"] == "pkg:pypi/flask@2.0.0"


def test_spdx_json_upload(client):
    payload = register(client, "spdx@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    sbom = upload_sbom(
        client, headers, product["id"], json.dumps(SPDX_JSON).encode(), filename="bom.spdx.json"
    )
    assert sbom["format"] == "spdx-json"
    components = client.get(f"/api/v1/sboms/{sbom['id']}/components").json()
    assert components["items"][0]["ecosystem"] == "maven"


def test_spdx_tag_value_upload(client):
    payload = register(client, "spdxtv@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    sbom = upload_sbom(client, headers, product["id"], SPDX_TAG_VALUE, filename="bom.spdx")
    assert sbom["format"] == "spdx-tag-value"
    components = client.get(f"/api/v1/sboms/{sbom['id']}/components").json()
    assert components["items"][0]["version"] == "2.31.0"


def test_duplicate_components_are_deduplicated(client):
    payload = register(client, "dedupe@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    component = {
        "type": "library",
        "bom-ref": "a",
        "name": "django",
        "version": "3.2.0",
        "purl": "pkg:pypi/django@3.2.0",
    }
    document = cyclonedx_document([component, {**component, "bom-ref": "b"}])
    sbom = upload_sbom(client, headers, product["id"], document)
    components = client.get(f"/api/v1/sboms/{sbom['id']}/components").json()
    assert components["total"] == 1


@pytest.mark.parametrize(
    "data,filename,expected",
    [
        (b'{"bomFormat":"CycloneDX"', "bad.json", 400),
        (b"PK\x03\x04archive", "bom.zip", 400),
        (b"\x7fELFbinary", "bom.json", 400),
        (
            b'<?xml version="1.0"?><!DOCTYPE bom [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
            b'<bom xmlns="http://cyclonedx.org/schema/bom/1.5">&x;</bom>',
            "bom.xml",
            400,
        ),
        (b'{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}', "empty.json", 400),
        (b"not a document at all", "bom.json", 400),
        (b'{"bomFormat":"CycloneDX","components":[]}', "bom.exe", 400),
    ],
)
def test_malicious_or_malformed_uploads_rejected(client, data, filename, expected):
    payload = register(client, f"reject-{abs(hash(filename + str(data)))}@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    response = client.post(
        "/api/v1/sboms/upload",
        files={"file": (filename, data, "application/octet-stream")},
        data={"product_id": product["id"]},
        headers=headers,
    )
    assert response.status_code == expected
    assert response.json()["error"]["code"] in {"upload_rejected", "validation_error"}


def test_sbom_download_returns_original_document(client):
    payload = register(client, "download@example.com")
    headers = csrf_headers(payload)
    product = create_product(client, headers)
    document = cyclonedx_document()
    sbom = upload_sbom(client, headers, product["id"], document)
    response = client.get(f"/api/v1/sboms/{sbom['id']}/download")
    assert response.status_code == 200
    assert response.content == document
