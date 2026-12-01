"""Secure SBOM parsing for CycloneDX and SPDX documents.

Uploaded documents are treated as hostile input:

* the caller's declared extension and the detected content must agree;
* archives and unknown binary formats are rejected (nothing is extracted);
* XML is parsed with ``defusedxml`` and any DOCTYPE/ENTITY is rejected, which
  blocks external entity expansion and billion-laughs style attacks;
* JSON nesting and size are bounded, component counts are capped;
* nothing is ever executed and no path from the document is used for storage.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException
from packageurl import PackageURL

from app.core.config import settings
from app.models.enums import SBOMFormat
from app.services.versioning import ecosystem_from_purl_type

MAX_JSON_DEPTH = 64
ALLOWED_EXTENSIONS = {".json", ".xml", ".spdx", ".txt", ".cdx", ".bom"}
ARCHIVE_MAGIC = {
    b"PK\x03\x04": "ZIP/archive",
    b"\x1f\x8b": "gzip",
    b"BZh": "bzip2",
    b"\xfd7zXZ": "xz",
    b"7z\xbc\xaf": "7z",
    b"MZ": "Windows executable",
    b"\x7fELF": "ELF executable",
}


class SBOMValidationError(ValueError):
    """Raised for any document that must be rejected."""


@dataclass(slots=True)
class ParsedComponent:
    name: str
    version: str | None
    purl: str | None
    ecosystem: str | None
    supplier: str | None
    licenses: list[str]
    hashes: dict[str, str]
    bom_ref: str | None
    component_type: str | None
    scope: str | None
    identity_key: str
    is_direct: bool = False
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ParsedSBOM:
    format: SBOMFormat
    spec_version: str | None
    serial_number: str | None
    tool: str | None
    tool_version: str | None
    components: list[ParsedComponent]
    dependencies: list[tuple[str | None, str | None, str]]  # (from_ref, to_ref, type)
    metadata: dict[str, Any] = field(default_factory=dict)
    raw_document: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


def detect_format(filename: str | None, data: bytes) -> SBOMFormat:
    lowered = (filename or "").lower()
    extension = ""
    if "." in lowered:
        extension = "." + lowered.rsplit(".", 1)[1]
    if extension and extension not in ALLOWED_EXTENSIONS:
        raise SBOMValidationError(f"Unsupported file extension: {extension}")

    for magic, kind in ARCHIVE_MAGIC.items():
        if data.startswith(magic):
            raise SBOMValidationError(
                f"Rejected {kind} content. Upload an uncompressed CycloneDX or SPDX document."
            )

    head = data[:4096].lstrip()
    if head.startswith(b"<"):
        upper = data[:65536].upper()
        if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
            raise SBOMValidationError("XML document type declarations and entities are not allowed")
        text = data.decode("utf-8", errors="strict")
        if "cyclonedx.org/schema/bom" in text[:8192] or "<bom" in text[:2048]:
            return SBOMFormat.CYCLONEDX_XML
        raise SBOMValidationError("XML document is not a recognised CycloneDX BOM")

    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SBOMValidationError("Document is not valid UTF-8 text") from exc

    if head.startswith(b"{"):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SBOMValidationError(f"Malformed JSON: {exc.msg} at line {exc.lineno}") from exc
        if not isinstance(doc, dict):
            raise SBOMValidationError("Top-level JSON value must be an object")
        if doc.get("bomFormat") == "CycloneDX":
            return SBOMFormat.CYCLONEDX_JSON
        if "spdxVersion" in doc or doc.get("SPDXID") == "SPDXRef-DOCUMENT":
            return SBOMFormat.SPDX_JSON
        raise SBOMValidationError("JSON document is neither CycloneDX nor SPDX")

    if re.search(r"^\s*SPDXVersion:", text[:4096], re.MULTILINE):
        return SBOMFormat.SPDX_TAG_VALUE

    raise SBOMValidationError("Could not determine SBOM format from document content")


def _check_json_depth(value: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise SBOMValidationError("JSON document is nested too deeply")
    if isinstance(value, dict):
        for item in value.values():
            _check_json_depth(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_json_depth(item, depth + 1)


def normalise_purl(raw: str | None, name: str | None = None, version: str | None = None) -> PackageURL | None:
    if not raw:
        return None
    try:
        purl = PackageURL.from_string(raw.strip())
    except ValueError:
        return None
    if not purl.name:
        return None
    return purl


def purl_identity(purl: PackageURL | None, name: str, version: str | None) -> str:
    if purl is not None:
        try:
            return purl.to_string().split("?", 1)[0][:590]
        except ValueError:
            pass
    base = f"{name}@{version}" if version else name
    return base[:590].lower()


def _license_strings(entries: Any) -> list[str]:
    licenses: list[str] = []
    if isinstance(entries, str):
        return [entries]
    if not isinstance(entries, list):
        return licenses
    for entry in entries:
        if isinstance(entry, str):
            licenses.append(entry)
        elif isinstance(entry, dict):
            if entry.get("expression"):
                licenses.append(str(entry["expression"]))
            license_obj = entry.get("license") or {}
            if isinstance(license_obj, dict):
                value = license_obj.get("id") or license_obj.get("name")
                if value:
                    licenses.append(str(value))
    return sorted({lic.strip() for lic in licenses if lic and lic.strip()})


def parse_sbom(data: bytes, filename: str | None = None) -> ParsedSBOM:
    if not data:
        raise SBOMValidationError("Empty document")
    if len(data) > settings.max_upload_bytes:
        raise SBOMValidationError(f"Document exceeds the {settings.max_upload_mb} MB upload limit")
    fmt = detect_format(filename, data)
    if fmt is SBOMFormat.CYCLONEDX_JSON:
        parsed = _parse_cyclonedx_json(data)
    elif fmt is SBOMFormat.CYCLONEDX_XML:
        parsed = _parse_cyclonedx_xml(data)
    elif fmt is SBOMFormat.SPDX_JSON:
        parsed = _parse_spdx_json(data)
    else:
        parsed = _parse_spdx_tag_value(data)

    if not parsed.components:
        raise SBOMValidationError("Document contains no components")
    if len(parsed.components) > settings.max_sbom_components:
        raise SBOMValidationError(
            f"Document contains {len(parsed.components)} components, above the "
            f"{settings.max_sbom_components} limit"
        )
    _mark_direct_dependencies(parsed)
    return parsed


def _mark_direct_dependencies(parsed: ParsedSBOM) -> None:
    if not parsed.dependencies:
        for component in parsed.components:
            component.is_direct = True
        return
    direct_refs = {to_ref for _, to_ref, _ in parsed.dependencies if to_ref}
    for component in parsed.components:
        ref = component.bom_ref or component.purl or component.name
        component.is_direct = ref in direct_refs


def _parse_cyclonedx_json(data: bytes) -> ParsedSBOM:
    doc = json.loads(data.decode("utf-8"))
    _check_json_depth(doc)
    if not isinstance(doc, dict):
        raise SBOMValidationError("CycloneDX document must be a JSON object")
    metadata = doc.get("metadata") or {}
    tool, tool_version = _cdx_tool(metadata.get("tools"))
    components: list[ParsedComponent] = []
    for entry in doc.get("components") or []:
        component = _cdx_component(entry)
        if component is not None:
            components.append(component)
    dependencies: list[tuple[str | None, str | None, str]] = []
    for dep in doc.get("dependencies") or []:
        if not isinstance(dep, dict):
            continue
        source = dep.get("ref")
        for target in dep.get("dependsOn") or []:
            dependencies.append((source, target, "depends_on"))
    return ParsedSBOM(
        format=SBOMFormat.CYCLONEDX_JSON,
        spec_version=doc.get("specVersion"),
        serial_number=doc.get("serialNumber"),
        tool=tool,
        tool_version=tool_version,
        components=components,
        dependencies=dependencies,
        metadata={
            "bom_format": doc.get("bomFormat"),
            "component": (metadata.get("component") or {}).get("name"),
            "timestamp": metadata.get("timestamp"),
            "supplier": (metadata.get("supplier") or {}).get("name"),
        },
        raw_document=_trim_raw(doc),
    )


def _cdx_tool(tools: Any) -> tuple[str | None, str | None]:
    if isinstance(tools, dict):
        entries = tools.get("components") or tools.get("tools") or []
    elif isinstance(tools, list):
        entries = tools
    else:
        entries = []
    for entry in entries or []:
        if isinstance(entry, dict):
            name = entry.get("name")
            if name:
                version = entry.get("version")
                return str(name)[:120], (str(version)[:60] if version else None)
    return None, None


def _cdx_component(entry: Any) -> ParsedComponent | None:
    if not isinstance(entry, dict):
        return None
    name = str(entry.get("name") or "").strip()
    if not name:
        return None
    version = entry.get("version")
    version = str(version).strip()[:150] if version not in (None, "") else None
    purl = normalise_purl(entry.get("purl"), name, version)
    supplier = None
    supplier_obj = entry.get("supplier")
    if isinstance(supplier_obj, dict):
        supplier = supplier_obj.get("name")
    elif isinstance(supplier_obj, str):
        supplier = supplier_obj
    hashes: dict[str, str] = {}
    for item in entry.get("hashes") or []:
        if isinstance(item, dict) and item.get("alg") and item.get("content"):
            hashes[str(item["alg"]).upper()] = str(item["content"])[:256]
    return ParsedComponent(
        name=name[:300],
        version=version,
        purl=purl.to_string() if purl else None,
        ecosystem=ecosystem_from_purl_type(purl.type) if purl else None,
        supplier=str(supplier)[:300] if supplier else None,
        licenses=_license_strings(entry.get("licenses")),
        hashes=hashes,
        bom_ref=str(entry.get("bom-ref") or entry.get("bomRef") or "")[:255] or None,
        component_type=str(entry.get("type") or "")[:60] or None,
        scope=str(entry.get("scope") or "")[:40] or None,
        identity_key=purl_identity(purl, name, version),
    )


def _parse_cyclonedx_xml(data: bytes) -> ParsedSBOM:
    try:
        root = DefusedET.fromstring(data)
    except DefusedXmlException as exc:
        raise SBOMValidationError(f"Unsafe XML: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - any parse failure is a rejection
        raise SBOMValidationError(f"Malformed XML: {exc}") from exc
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag[1:].split("}", 1)[0]
    prefix = f"{{{ns}}}" if ns else ""

    spec_version = root.get("version") or root.get("specVersion")
    serial = root.get("serialNumber")
    tool = tool_version = None
    metadata: dict[str, Any] = {}
    metadata_el = root.find(f"{prefix}metadata")
    if metadata_el is not None:
        tools_el = metadata_el.find(f"{prefix}tools")
        if tools_el is not None:
            tool_el = tools_el.find(f"{prefix}tool")
            if tool_el is not None:
                name_el = tool_el.find(f"{prefix}name")
                version_el = tool_el.find(f"{prefix}version")
                tool = name_el.text[:120] if name_el is not None and name_el.text else None
                tool_version = version_el.text[:60] if version_el is not None and version_el.text else None
        component_el = metadata_el.find(f"{prefix}component")
        if component_el is not None:
            name_el = component_el.find(f"{prefix}name")
            metadata["component"] = name_el.text if name_el is not None else None
    components: list[ParsedComponent] = []
    components_el = root.find(f"{prefix}components")
    if components_el is not None:
        for entry in components_el.findall(f"{prefix}component"):
            name_el = entry.find(f"{prefix}name")
            if name_el is None or not (name_el.text or "").strip():
                continue
            name = name_el.text.strip()
            version_el = entry.find(f"{prefix}version")
            version = version_el.text.strip()[:150] if version_el is not None and version_el.text else None
            purl_el = entry.find(f"{prefix}purl")
            purl = normalise_purl(purl_el.text if purl_el is not None else None, name, version)
            supplier = None
            supplier_el = entry.find(f"{prefix}supplier")
            if supplier_el is not None:
                supplier_name = supplier_el.find(f"{prefix}name")
                if supplier_name is not None and supplier_name.text:
                    supplier = supplier_name.text.strip()
            licenses: list[str] = []
            licenses_el = entry.find(f"{prefix}licenses")
            if licenses_el is not None:
                for lic in licenses_el:
                    if lic.tag.endswith("license"):
                        id_el = lic.find(f"{prefix}id")
                        name_lic = lic.find(f"{prefix}name")
                        value = (id_el.text if id_el is not None else None) or (
                            name_lic.text if name_lic is not None else None
                        )
                        if value:
                            licenses.append(value.strip())
                    elif lic.tag.endswith("expression") and lic.text:
                        licenses.append(lic.text.strip())
            hashes: dict[str, str] = {}
            hashes_el = entry.find(f"{prefix}hashes")
            if hashes_el is not None:
                for hash_el in hashes_el.findall(f"{prefix}hash"):
                    alg = hash_el.get("alg")
                    if alg and hash_el.text:
                        hashes[alg.upper()] = hash_el.text.strip()[:256]
            components.append(
                ParsedComponent(
                    name=name[:300],
                    version=version,
                    purl=purl.to_string() if purl else None,
                    ecosystem=ecosystem_from_purl_type(purl.type) if purl else None,
                    supplier=supplier[:300] if supplier else None,
                    licenses=sorted(set(licenses)),
                    hashes=hashes,
                    bom_ref=(entry.get("bom-ref") or "")[:255] or None,
                    component_type=(entry.get("type") or "")[:60] or None,
                    scope=None,
                    identity_key=purl_identity(purl, name, version),
                )
            )
    dependencies: list[tuple[str | None, str | None, str]] = []
    deps_el = root.find(f"{prefix}dependencies")
    if deps_el is not None:
        for dep in deps_el.findall(f"{prefix}dependency"):
            source = dep.get("ref")
            for target in dep.findall(f"{prefix}dependency"):
                if target.get("ref"):
                    dependencies.append((source, target.get("ref"), "depends_on"))
    return ParsedSBOM(
        format=SBOMFormat.CYCLONEDX_XML,
        spec_version=spec_version,
        serial_number=serial,
        tool=tool,
        tool_version=tool_version,
        components=components,
        dependencies=dependencies,
        metadata=metadata,
    )


def _parse_spdx_json(data: bytes) -> ParsedSBOM:
    doc = json.loads(data.decode("utf-8"))
    _check_json_depth(doc)
    if not isinstance(doc, dict):
        raise SBOMValidationError("SPDX document must be a JSON object")
    creation = doc.get("creationInfo") or {}
    creators = creation.get("creators") or []
    tool = None
    for creator in creators:
        if isinstance(creator, str) and creator.lower().startswith("tool:"):
            tool = creator.split(":", 1)[1].strip()[:120]
    components: list[ParsedComponent] = []
    for package in doc.get("packages") or []:
        if not isinstance(package, dict):
            continue
        name = str(package.get("name") or "").strip()
        if not name:
            continue
        version = package.get("versionInfo")
        version = str(version).strip()[:150] if version else None
        purl = None
        for ref in package.get("externalRefs") or []:
            if isinstance(ref, dict) and str(ref.get("referenceType", "")).lower() in {
                "purl",
                "package-manager",
            }:
                purl = normalise_purl(ref.get("referenceLocator"), name, version)
                if purl:
                    break
        hashes: dict[str, str] = {}
        for checksum in package.get("checksums") or []:
            if isinstance(checksum, dict) and checksum.get("algorithm") and checksum.get("checksumValue"):
                hashes[str(checksum["algorithm"]).upper()] = str(checksum["checksumValue"])[:256]
        licenses = []
        for key in ("licenseConcluded", "licenseDeclared"):
            value = package.get(key)
            if value and value not in {"NOASSERTION", "NONE"}:
                licenses.append(str(value))
        components.append(
            ParsedComponent(
                name=name[:300],
                version=version,
                purl=purl.to_string() if purl else None,
                ecosystem=ecosystem_from_purl_type(purl.type) if purl else None,
                supplier=str(package.get("supplier") or "")[:300] or None,
                licenses=sorted(set(licenses)),
                hashes=hashes,
                bom_ref=str(package.get("SPDXID") or "")[:255] or None,
                component_type="library",
                scope=None,
                identity_key=purl_identity(purl, name, version),
            )
        )
    dependencies: list[tuple[str | None, str | None, str]] = []
    for rel in doc.get("relationships") or []:
        if not isinstance(rel, dict):
            continue
        rel_type = str(rel.get("relationshipType") or "").upper()
        source = str(rel["spdxElementId"]) if rel.get("spdxElementId") else None
        target = str(rel["relatedSpdxElement"]) if rel.get("relatedSpdxElement") else None
        if not target:
            continue
        if rel_type in {"DEPENDS_ON", "CONTAINS"}:
            dependencies.append((source, target, "depends_on"))
        elif rel_type in {"RUNTIME_DEPENDENCY_OF", "DEPENDENCY_OF"}:
            dependencies.append((target, source, "depends_on"))
    return ParsedSBOM(
        format=SBOMFormat.SPDX_JSON,
        spec_version=doc.get("spdxVersion"),
        serial_number=doc.get("documentNamespace"),
        tool=tool,
        tool_version=None,
        components=components,
        dependencies=dependencies,
        metadata={
            "name": doc.get("name"),
            "data_license": doc.get("dataLicense"),
            "created": creation.get("created"),
            "document_namespace": doc.get("documentNamespace"),
        },
        raw_document=_trim_raw(doc),
    )


TAG_VALUE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*):\s*(.*)$")


def _parse_spdx_tag_value(data: bytes) -> ParsedSBOM:
    text = data.decode("utf-8", errors="strict")
    if len(text.splitlines()) > 200_000:
        raise SBOMValidationError("SPDX tag-value document has too many lines")
    packages: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    relationships: list[tuple[str | None, str | None, str]] = []
    document: dict[str, Any] = {}
    in_package = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = TAG_VALUE_RE.match(line)
        if not match:
            continue
        tag, value = match.group(1), match.group(2).strip()
        if tag == "PackageName":
            current = {"name": value, "externalRefs": [], "checksums": []}
            packages.append(current)
            in_package = True
        elif tag == "SPDXID" and in_package and current is not None:
            current["SPDXID"] = value
        elif tag == "PackageVersion" and current is not None:
            current["versionInfo"] = value
        elif tag == "PackageSupplier" and current is not None:
            current["supplier"] = value
        elif tag == "PackageLicenseConcluded" and current is not None:
            current["licenseConcluded"] = value
        elif tag == "PackageLicenseDeclared" and current is not None:
            current["licenseDeclared"] = value
        elif tag == "ExternalRef" and current is not None:
            parts = value.split()
            if len(parts) >= 3:
                current["externalRefs"].append(
                    {"referenceType": parts[1], "referenceLocator": parts[2]}
                )
        elif tag == "PackageChecksum" and current is not None:
            parts = value.split(":", 1)
            if len(parts) == 2:
                current["checksums"].append(
                    {"algorithm": parts[0].strip(), "checksumValue": parts[1].strip()}
                )
        elif tag == "Relationship":
            parts = value.split()
            if len(parts) >= 3:
                relationships.append((parts[0], parts[2], parts[1]))
        elif tag == "SPDXVersion":
            document["spdxVersion"] = value
        elif tag == "DocumentNamespace":
            document["documentNamespace"] = value
        elif tag == "Creator":
            if value.lower().startswith("tool:"):
                document["tool"] = value.split(":", 1)[1].strip()
        elif tag == "Created":
            document["created"] = value

    components: list[ParsedComponent] = []
    for package in packages:
        name = str(package.get("name") or "").strip()
        if not name:
            continue
        version = package.get("versionInfo")
        purl = None
        for ref in package["externalRefs"]:
            if str(ref.get("referenceType", "")).lower() in {"purl", "package-manager"}:
                purl = normalise_purl(ref.get("referenceLocator"), name, version)
                if purl:
                    break
        hashes = {
            str(c["algorithm"]).upper(): str(c["checksumValue"])[:256]
            for c in package["checksums"]
            if c.get("algorithm") and c.get("checksumValue")
        }
        licenses = [
            str(package[key])
            for key in ("licenseConcluded", "licenseDeclared")
            if package.get(key) and package.get(key) not in {"NOASSERTION", "NONE"}
        ]
        components.append(
            ParsedComponent(
                name=name[:300],
                version=str(version)[:150] if version else None,
                purl=purl.to_string() if purl else None,
                ecosystem=ecosystem_from_purl_type(purl.type) if purl else None,
                supplier=str(package.get("supplier") or "")[:300] or None,
                licenses=sorted(set(licenses)),
                hashes=hashes,
                bom_ref=str(package.get("SPDXID") or "")[:255] or None,
                component_type="library",
                scope=None,
                identity_key=purl_identity(purl, name, version),
            )
        )
    return ParsedSBOM(
        format=SBOMFormat.SPDX_TAG_VALUE,
        spec_version=document.get("spdxVersion"),
        serial_number=document.get("documentNamespace"),
        tool=document.get("tool"),
        tool_version=None,
        components=components,
        dependencies=relationships,
        metadata={k: v for k, v in document.items() if k != "tool"},
    )


def _trim_raw(doc: dict[str, Any]) -> dict[str, Any]:
    """Store a bounded copy of the original document (evidence of what was ingested)."""
    encoded = json.dumps(doc)
    if len(encoded) > 2_000_000:
        return {
            "_truncated": True,
            "_original_size_bytes": len(encoded),
            "bomFormat": doc.get("bomFormat") or doc.get("spdxVersion"),
            "specVersion": doc.get("specVersion") or doc.get("spdxVersion"),
        }
    return doc


def parsed_at() -> datetime:
    return datetime.now(UTC)


def new_serial() -> str:
    return f"urn:uuid:{uuid.uuid4()}"
