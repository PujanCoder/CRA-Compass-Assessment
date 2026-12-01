"""SBOM generation through external tools (Syft, cdxgen).

Safety properties:

* executables are resolved with ``shutil.which`` and never assumed present;
* arguments are passed as a list (no shell), so no customer string is ever
  interpreted by a shell;
* targets are restricted to the configured workspace directory or a validated
  container image reference;
* every subprocess runs with a timeout, a minimal environment, an output size
  cap and, on POSIX, CPU/memory/file-size limits.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess  # nosec B404
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)

IMAGE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._\-/:@]{0,199}$")
MAX_OUTPUT_BYTES = 100 * 1024 * 1024


class GenerationError(RuntimeError):
    """Raised when a generator cannot run or produces unusable output."""


@dataclass(slots=True)
class ToolStatus:
    name: str
    available: bool
    path: str | None
    version: str | None
    install_hint: str


@dataclass(slots=True)
class GenerationResult:
    data: bytes
    tool: str
    tool_version: str | None
    target: str
    target_type: str
    warnings: list[str] = field(default_factory=list)


def _tool_version(binary_path: str) -> str | None:
    try:
        completed = subprocess.run(  # nosec B603
            [binary_path, "version"],
            capture_output=True,
            timeout=20,
            check=False,
            env={"PATH": os.environ.get("PATH", "")},
        )
        output = (completed.stdout or completed.stderr).decode("utf-8", errors="replace")
        match = re.search(r"(\d+\.\d+(?:\.\d+)?)", output)
        return match.group(1) if match else None
    except (OSError, subprocess.SubprocessError):
        return None


def tool_status() -> list[ToolStatus]:
    hints = {
        "syft": "https://github.com/anchore/syft#installation (brew install syft | choco install syft)",
        "cdxgen": "https://github.com/CycloneDX/cdxgen#installation (npm install -g @cyclonedx/cdxgen)",
    }
    statuses: list[ToolStatus] = []
    for name, binary in (("syft", settings.syft_binary), ("cdxgen", settings.cdxgen_binary)):
        path = shutil.which(binary)
        statuses.append(
            ToolStatus(
                name=name,
                available=path is not None,
                path=path,
                version=_tool_version(path) if path else None,
                install_hint=hints[name],
            )
        )
    return statuses


def _resolve_local_target(target: str) -> Path:
    workspace = settings.workspace_dir.resolve()
    candidate = Path(target).expanduser()
    if not candidate.is_absolute():
        candidate = workspace / candidate
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise GenerationError(f"Target path does not exist: {target}") from exc
    if not str(resolved).startswith(str(workspace) + os.sep) and resolved != workspace:
        raise GenerationError(
            "Target must be inside the configured workspace directory "
            f"({workspace}). Set WORKSPACE_DIR to allow other roots."
        )
    return resolved


def _validate_image(target: str) -> str:
    if not IMAGE_RE.match(target) or ".." in target:
        raise GenerationError("Invalid container image reference")
    return target


def _limits() -> Callable[[], None] | None:
    if os.name != "posix":
        return None

    def _apply() -> None:  # pragma: no cover - runs in the child process
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (settings.tool_timeout_seconds, settings.tool_timeout_seconds))
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT_BYTES, MAX_OUTPUT_BYTES))
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))

    return _apply


def _run(args: list[str], timeout: int | None = None) -> subprocess.CompletedProcess[bytes]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(settings.workspace_dir),
        "LANG": "C.UTF-8",
    }
    try:
        completed = subprocess.run(  # nosec B603
            args,
            capture_output=True,
            timeout=timeout or settings.tool_timeout_seconds,
            check=False,
            shell=False,
            env=env,
            cwd=str(settings.workspace_dir),
            preexec_fn=_limits(),
        )
    except subprocess.TimeoutExpired as exc:
        raise GenerationError(
            f"SBOM generation timed out after {timeout or settings.tool_timeout_seconds} seconds"
        ) from exc
    except OSError as exc:
        raise GenerationError(f"Could not execute generator: {exc}") from exc
    return completed


def generate_sbom(
    *, tool: str, target_type: str, target: str, timeout: int | None = None
) -> GenerationResult:
    if tool == "cdxgen":
        raise GenerationError("Use the cdxgen generation path for cdxgen")
    if tool != "syft":
        raise GenerationError("Unsupported generator")
    if target_type not in {"directory", "file", "image"}:
        raise GenerationError("Unsupported target type")

    binary_name = settings.syft_binary if tool == "syft" else settings.cdxgen_binary
    binary = shutil.which(binary_name)
    if binary is None:
        raise GenerationError(
            f"{tool} is not installed. Install it to generate SBOMs from {target_type} targets."
        )

    warnings: list[str] = []
    if target_type == "image":
        if tool != "syft":
            raise GenerationError("Container image scanning is only supported with Syft")
        scan_target = _validate_image(target)
        args = [binary, f"registry:{scan_target}", "-o", "cyclonedx-json", "-q"]
    else:
        resolved = _resolve_local_target(target)
        if target_type == "directory":
            args = [binary, f"dir:{resolved}", "-o", "cyclonedx-json", "-q"]
        else:
            args = [binary, f"file:{resolved}", "-o", "cyclonedx-json", "-q"]
        scan_target = str(resolved)

    completed = _run(args, timeout)
    if completed.returncode != 0:
        message = (completed.stderr or b"").decode("utf-8", errors="replace")[:800]
        raise GenerationError(f"{tool} failed with exit code {completed.returncode}: {message}")
    data = completed.stdout or b""
    if len(data) > MAX_OUTPUT_BYTES:
        raise GenerationError("Generator output exceeds the size limit")
    if not data:
        raise GenerationError("Generator produced no output")
    return GenerationResult(
        data=data,
        tool=tool,
        tool_version=_tool_version(binary),
        target=scan_target,
        target_type=target_type,
        warnings=warnings,
    )


def generate_with_cdxgen(*, target: str, project_type: str | None = None, timeout: int | None = None) -> GenerationResult:
    binary = shutil.which(settings.cdxgen_binary)
    if binary is None:
        raise GenerationError(
            "cdxgen is not installed. Install it to generate CycloneDX SBOMs for development ecosystems."
        )
    resolved = _resolve_local_target(target)
    with tempfile.TemporaryDirectory(dir=settings.workspace_dir) as tmp:
        output = Path(tmp) / "bom.json"
        args = [binary, "-o", str(output), "--spec-version", "1.5", "--no-install-deps", str(resolved)]
        if project_type:
            if not re.match(r"^[a-z0-9_+-]{1,40}$", project_type):
                raise GenerationError("Invalid project type")
            args.extend(["-t", project_type])
        completed = _run(args, timeout)
        if completed.returncode != 0:
            message = (completed.stderr or b"").decode("utf-8", errors="replace")[:800]
            raise GenerationError(f"cdxgen failed with exit code {completed.returncode}: {message}")
        if not output.exists():
            raise GenerationError("cdxgen produced no output file")
        data = output.read_bytes()
    if len(data) > MAX_OUTPUT_BYTES:
        raise GenerationError("Generator output exceeds the size limit")
    return GenerationResult(
        data=data,
        tool="cdxgen",
        tool_version=_tool_version(binary),
        target=str(resolved),
        target_type="directory",
        warnings=[],
    )
