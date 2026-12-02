"""Evidence-based reachability analysis for customer source archives.

What this module can prove and what it cannot:

* ``imported``  - a source file imports the module that belongs to a component.
* ``called``    - a call site invokes a symbol reached through that import
  (Python only, name/attribute calls; dynamic dispatch is not followed).

Import-level evidence is recorded as ``static_call_path`` reachability, and the
assessment factors state explicitly whether call-level evidence exists.  A
component that is never imported is *not* marked safe: dynamic imports, plugin
loading and reflection all defeat static analysis, so the result is reported as
"not found" and the previous reachability classification is left alone.
"""

from __future__ import annotations

import ast
import io
import re
import shutil
import subprocess  # nosec B404
import tempfile
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import get_logger
from app.models.enums import (
    EvidenceType,
    ReachabilityLevel,
    ReachabilityMethod,
    ReviewStatus,
)
from app.models.product import Product, SBOM, SBOMComponent
from app.models.security import ExploitabilityAssessment, ProductVulnerability
from app.services.evidence import store_evidence

logger = get_logger(__name__)

MAX_ARCHIVE_BYTES = 40 * 1024 * 1024
MAX_FILES = 5000
MAX_FILE_BYTES = 2 * 1024 * 1024
ALLOWED_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
JS_IMPORT_RE = re.compile(
    r"""(?:require\(\s*['"](?P<require>[^'"]+)['"]\s*\)|from\s+['"](?P<from>[^'"]+)['"]|import\s+['"](?P<side>[^'"]+)['"])"""
)


class UnsafeArchiveError(ValueError):
    """Raised when an uploaded archive violates the extraction policy."""


@dataclass(slots=True)
class ComponentEvidence:
    component_id: uuid.UUID
    name: str
    imported: bool = False
    files: list[str] = field(default_factory=list)
    called_symbols: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "component_id": str(self.component_id),
            "name": self.name,
            "imported": self.imported,
            "import_files": sorted(self.files)[:20],
            "called_symbols": sorted(self.called_symbols)[:20],
        }


def extract_archive(payload: bytes) -> dict[str, str]:
    """Extract only source files, with hard limits and no path traversal."""
    if len(payload) > MAX_ARCHIVE_BYTES:
        raise UnsafeArchiveError("Archive exceeds the 40 MB limit for source analysis")
    try:
        archive = zipfile.ZipFile(io.BytesIO(payload))
    except zipfile.BadZipFile as exc:
        raise UnsafeArchiveError("Upload is not a valid ZIP archive") from exc

    files: dict[str, str] = {}
    total_uncompressed = 0
    for info in archive.infolist()[:MAX_FILES]:
        if info.is_dir():
            continue
        name = info.filename
        if name.startswith("/") or ".." in Path(name).parts or "\\" in name:
            raise UnsafeArchiveError(f"Unsafe path in archive: {name}")
        suffix = Path(name).suffix.lower()
        if suffix not in ALLOWED_SUFFIXES:
            continue
        if info.file_size > MAX_FILE_BYTES:
            continue
        total_uncompressed += info.file_size
        if total_uncompressed > MAX_ARCHIVE_BYTES:
            raise UnsafeArchiveError("Archive expands beyond the analysis limit")
        with archive.open(info) as handle:
            raw = handle.read(MAX_FILE_BYTES)
        try:
            files[name] = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
    return files


def _python_imports(tree: ast.AST) -> set[str]:
    return set(_python_import_map(tree).values())


def _python_import_map(tree: ast.AST) -> dict[str, str]:
    """Local name -> top-level module, e.g. ``connection`` -> ``django``."""
    mapping: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                mapping[alias.asname or root] = root
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            root = node.module.split(".")[0]
            mapping[root] = root
            for alias in node.names:
                mapping[alias.asname or alias.name] = root
    return mapping


def _python_called_symbols(tree: ast.AST, import_map: dict[str, str]) -> set[str]:
    """Symbols called through an imported name, resolved to the owning module."""
    called: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        attributes: list[str] = []
        while isinstance(func, ast.Attribute):
            attributes.append(func.attr)
            func = func.value
        if isinstance(func, ast.Name) and func.id in import_map:
            chain = ".".join([func.id, *reversed(attributes)]) if attributes else func.id
            called.add(f"{import_map[func.id]}:{chain}")
    return called


def _js_imports(source: str) -> set[str]:
    packages: set[str] = set()
    for match in JS_IMPORT_RE.finditer(source):
        target = match.group("require") or match.group("from") or match.group("side")
        if not target or target.startswith("."):
            continue
        parts = target.split("/")
        packages.add("/".join(parts[:2]) if target.startswith("@") else parts[0])
    return packages


def _normalise(name: str) -> str:
    return name.lower().replace("_", "-").replace(".", "-")


def analyse_sources(
    files: dict[str, str], components: list[SBOMComponent]
) -> dict[str, Any]:
    index: dict[str, SBOMComponent] = {}
    for component in components:
        candidates = {
            _normalise(component.name),
            _normalise(component.name.split("/")[-1]),
            _normalise(component.name.split(".")[-1]),
        }
        for candidate in candidates:
            index.setdefault(candidate, component)

    evidence: dict[uuid.UUID, ComponentEvidence] = {
        component.id: ComponentEvidence(component.id, component.name) for component in components
    }
    parsed_files = 0
    python_files = 0
    javascript_files = 0
    syntax_errors: list[str] = []

    for path, source in files.items():
        suffix = Path(path).suffix.lower()
        if suffix == ".py":
            python_files += 1
            try:
                tree = ast.parse(source)
            except SyntaxError as exc:
                syntax_errors.append(f"{path}: {exc.msg}")
                continue
            parsed_files += 1
            import_map = _python_import_map(tree)
            for root in set(import_map.values()):
                matched = index.get(_normalise(root))
                if matched is None:
                    continue
                entry = evidence[matched.id]
                entry.imported = True
                entry.files.append(path)
                for symbol in _python_called_symbols(tree, import_map):
                    if symbol.startswith(f"{root}:") and symbol not in entry.called_symbols:
                        entry.called_symbols.append(symbol)
        else:
            javascript_files += 1
            parsed_files += 1
            for package in _js_imports(source):
                matched = index.get(_normalise(package))
                if matched is None:
                    continue
                entry = evidence[matched.id]
                entry.imported = True
                entry.files.append(path)

    return {
        "files_scanned": len(files),
        "files_parsed": parsed_files,
        "python_files": python_files,
        "javascript_files": javascript_files,
        "syntax_errors": syntax_errors[:50],
        "components": [entry.as_dict() for entry in evidence.values()],
        "imported_components": [entry.as_dict() for entry in evidence.values() if entry.imported],
    }


def semgrep_status() -> dict[str, Any]:
    binary = shutil.which("semgrep")
    return {
        "available": binary is not None,
        "binary": binary,
        "config": settings.semgrep_config,
        "note": (
            "Semgrep runs only when the binary and an explicit rules file are configured; "
            "rules are never downloaded automatically."
        ),
    }


def run_semgrep(files: dict[str, str]) -> dict[str, Any]:
    status = semgrep_status()
    if not status["available"]:
        return {"ran": False, "reason": "semgrep binary not found", "findings": []}
    if not settings.semgrep_config:
        return {"ran": False, "reason": "SEMGREP_CONFIG not configured", "findings": []}

    with tempfile.TemporaryDirectory(prefix="cra-semgrep-") as directory:
        root = Path(directory)
        for path, source in files.items():
            target = root / Path(path).name
            target.write_text(source, encoding="utf-8")
        try:
            completed = subprocess.run(  # nosec B603
                [status["binary"], "--json", "--quiet", "--config", settings.semgrep_config, str(root)],
                capture_output=True,
                text=True,
                timeout=min(settings.tool_timeout_seconds, 120),
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {"ran": False, "reason": "semgrep timed out", "findings": []}
        try:
            import json as _json

            payload = _json.loads(completed.stdout or "{}")
        except ValueError:
            return {"ran": False, "reason": "semgrep produced no JSON output", "findings": []}
        results = payload.get("results", [])
        return {
            "ran": True,
            "findings": [
                {
                    "rule": item.get("check_id"),
                    "path": item.get("path"),
                    "line": item.get("start", {}).get("line"),
                    "message": item.get("extra", {}).get("message"),
                }
                for item in results[:100]
            ],
            "count": len(results),
        }


def analyse_product_sources(
    db: Session,
    *,
    product: Product,
    payload: bytes,
    actor_id: uuid.UUID | None = None,
    sbom_id: uuid.UUID | None = None,
    run_semgrep_scan: bool = False,
) -> dict[str, Any]:
    sbom = None
    if sbom_id is not None:
        sbom = db.get(SBOM, sbom_id)
    if sbom is None or sbom.product_id != product.id:
        sbom = db.execute(
            select(SBOM)
            .where(SBOM.organisation_id == product.organisation_id, SBOM.product_id == product.id)
            .order_by(SBOM.created_at.desc())
        ).scalars().first()
    if sbom is None:
        raise ValueError("Product has no SBOM to analyse against")

    components = list(
        db.execute(select(SBOMComponent).where(SBOMComponent.sbom_id == sbom.id)).scalars().all()
    )
    files = extract_archive(payload)
    result = analyse_sources(files, components)
    semgrep_result = run_semgrep(files) if run_semgrep_scan else {"ran": False, "reason": "not requested"}
    result["semgrep"] = semgrep_result
    result["analysed_at"] = datetime.now(UTC).isoformat()
    result["sbom_id"] = str(sbom.id)

    evidence = store_evidence(
        db,
        organisation_id=product.organisation_id,
        evidence_type=EvidenceType.REACHABILITY,
        title=f"Source reachability analysis for {product.name}",
        source="cra-compass-reachability",
        content=__import__("json").dumps(result, indent=2, default=str),
        product_id=product.id,
        collection_method="python-ast" if not semgrep_result.get("ran") else "python-ast+semgrep",
        created_by_id=actor_id,
        metadata_extra={"sbom_id": str(sbom.id), "files": result["files_scanned"]},
    )

    updated = apply_to_assessments(db, product=product, sbom=sbom, analysis=result, evidence_id=evidence.id)
    result["assessments_updated"] = updated
    result["evidence_id"] = str(evidence.id)
    db.flush()
    return result


def apply_to_assessments(
    db: Session,
    *,
    product: Product,
    sbom: SBOM,
    analysis: dict[str, Any],
    evidence_id: uuid.UUID,
) -> int:
    imported = {
        item["component_id"]: item for item in analysis.get("imported_components", [])
    }
    rows = db.execute(
        select(ProductVulnerability).where(
            ProductVulnerability.organisation_id == product.organisation_id,
            ProductVulnerability.sbom_id == sbom.id,
        )
    ).scalars().all()

    updated = 0
    for association in rows:
        if str(association.component_id) not in imported:
            continue
        component_evidence = imported[str(association.component_id)]
        assessment = db.execute(
            select(ExploitabilityAssessment).where(
                ExploitabilityAssessment.organisation_id == product.organisation_id,
                ExploitabilityAssessment.product_id == product.id,
                ExploitabilityAssessment.vulnerability_id == association.vulnerability_id,
                ExploitabilityAssessment.component_id == association.component_id,
            )
        ).scalars().first()
        if assessment is None:
            continue
        if assessment.review_status is not ReviewStatus.PENDING:
            continue
        called = bool(component_evidence.get("called_symbols"))
        factors = dict(assessment.factors or {})
        factors.update(
            {
                "reachability_evidence": {
                    "evidence_id": str(evidence_id),
                    "method": ReachabilityMethod.PYTHON_CALL_ANALYSIS.value
                    if called
                    else ReachabilityMethod.PYTHON_IMPORT_ANALYSIS.value,
                    "import_files": component_evidence.get("import_files", [])[:10],
                    "called_symbols": component_evidence.get("called_symbols", [])[:10],
                    "call_level_evidence": called,
                },
                "auto_generated": factors.get("auto_generated", True),
            }
        )
        assessment.factors = factors
        assessment.reachability = ReachabilityLevel.STATIC_CALL_PATH
        assessment.reasoning = (
            assessment.reasoning
            + " Static source analysis found the component imported by the product source"
            + (" and calls into it were observed." if called else " (import-level evidence only; call sites were not observed).")
        )[:8000]
        updated += 1
    return updated
