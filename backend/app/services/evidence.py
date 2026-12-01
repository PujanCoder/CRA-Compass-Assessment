"""Evidence vault: append-only content storage with SHA-256 integrity checks.

Storing a SHA-256 hash proves what the content was at collection time; it does
not make the record immutable.  The verification endpoint recomputes the hash
from the stored object and reports whether the content changed.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.errors import NotFoundError
from app.models.enums import EvidenceType, EvidenceVerification
from app.models.security import Evidence

MAX_EVIDENCE_BYTES = 50 * 1024 * 1024


def _evidence_dir(organisation_id: uuid.UUID) -> Path:
    directory = settings.storage_dir / "evidence" / str(organisation_id)
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def store_evidence(
    db: Session,
    *,
    organisation_id: uuid.UUID,
    evidence_type: EvidenceType,
    title: str,
    source: str,
    content: bytes | str,
    product_id: uuid.UUID | None = None,
    source_url: str | None = None,
    collection_method: str = "manual",
    content_type: str = "text/plain",
    related_vulnerability_id: uuid.UUID | None = None,
    related_assessment_id: uuid.UUID | None = None,
    related_incident_id: uuid.UUID | None = None,
    created_by_id: uuid.UUID | None = None,
    metadata_extra: dict | None = None,
    persist_file: bool = True,
    object_path: str | None = None,
) -> Evidence:
    raw = content.encode("utf-8") if isinstance(content, str) else content
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise ValueError("Evidence content exceeds the 50 MB limit")
    digest = hashlib.sha256(raw).hexdigest()
    stored_path: str | None = None
    if object_path:
        stored_path = object_path
    elif persist_file:
        target = _evidence_dir(organisation_id) / f"{uuid.uuid4()}.bin"
        target.write_bytes(raw)
        stored_path = str(target.relative_to(settings.storage_dir))
    evidence = Evidence(
        organisation_id=organisation_id,
        product_id=product_id,
        evidence_type=evidence_type,
        title=title[:300],
        source=source[:200],
        source_url=source_url,
        collected_at=datetime.now(UTC),
        collection_method=collection_method[:120],
        content=raw.decode("utf-8", errors="replace") if len(raw) <= 1_000_000 else None,
        storage_path=stored_path,
        sha256=digest,
        size_bytes=len(raw),
        content_type=content_type[:120],
        related_vulnerability_id=related_vulnerability_id,
        related_assessment_id=related_assessment_id,
        related_incident_id=related_incident_id,
        metadata_extra=metadata_extra or {},
        created_by_id=created_by_id,
    )
    db.add(evidence)
    db.flush()
    return evidence


def verify_evidence(db: Session, evidence: Evidence) -> tuple[bool, str, str]:
    """Recompute the digest of the stored object.

    Returns ``(intact, stored_hash, computed_hash)``.  When the payload was
    stored inline (no object reference) the inline content is verified.
    """
    payload: bytes
    if evidence.storage_path:
        path = (settings.storage_dir / evidence.storage_path).resolve()
        storage_root = settings.storage_dir.resolve()
        if not str(path).startswith(str(storage_root)):
            raise NotFoundError("Evidence object path is outside the storage root")
        if not path.exists():
            evidence.verification_status = EvidenceVerification.TAMPERED
            db.flush()
            return False, evidence.sha256, ""
        payload = path.read_bytes()
    elif evidence.content is not None:
        payload = evidence.content.encode("utf-8")
    else:
        raise NotFoundError("Evidence has no stored payload")

    computed = hashlib.sha256(payload).hexdigest()
    intact = computed == evidence.sha256
    evidence.verification_status = (
        EvidenceVerification.VERIFIED if intact else EvidenceVerification.TAMPERED
    )
    evidence.verified_at = datetime.now(UTC)
    db.flush()
    return intact, evidence.sha256, computed
