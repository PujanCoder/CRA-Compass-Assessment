"""Continuous-intelligence endpoints: risk, supply chain, reachability, remediation,
attack surface, live events and the optional assistant.

Every response is computed from stored records.  Analytical payloads are
returned as JSON documents with their provenance (model version, source, note)
inside the body rather than being dressed up as official scores.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Query, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import OrgContext, PageParams, Permission, page_params, require_permission
from app.api.v1.common import get_product, get_sbom
from app.core.config import settings
from app.core.errors import NotFoundError, ValidationAppError
from app.core.logging import get_logger
from app.db.session import SessionLocal, get_db
from app.models.compliance import BackgroundJob
from app.models.enums import RemediationStatus, Severity
from app.models.intelligence import RemediationTask
from app.models.product import SBOMComponent
from app.models.security import ProductVulnerability, Vulnerability
from app.services import assistant
from app.services.attack_surface import build_attack_surface
from app.services.events import events_after, recent_events
from app.services.monitoring import run_sync_cycle
from app.services.reachability import analyse_product_sources, semgrep_status
from app.services.remediation import create_task_for_finding, verify_task
from app.services.risk import compute_product_risk, persist_snapshot, risk_trend
from app.services.sbom_diff import compare_sboms, dependency_graph, transitive_summary
from app.services.supply_chain import supply_chain_report
from app.services.vuln_sources import source_health
from app.services.audit import record_audit

logger = get_logger(__name__)
router = APIRouter(tags=["intelligence"])


# ---------------------------------------------------------------------------
# Product risk
# ---------------------------------------------------------------------------
@router.get("/products/{product_id}/risk")
def product_risk(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    product = get_product(db, context.organisation_id, product_id)
    return compute_product_risk(db, product)


@router.get("/products/{product_id}/risk/history")
def product_risk_history(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=365)] = 30,
) -> dict[str, Any]:
    product = get_product(db, context.organisation_id, product_id)
    return {"product_id": str(product.id), "history": risk_trend(db, product, limit=limit)}


@router.post("/products/{product_id}/risk/recompute", status_code=status.HTTP_201_CREATED)
def recompute_risk(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    product = get_product(db, context.organisation_id, product_id)
    snapshot = persist_snapshot(db, product, trigger="manual")
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="risk.recomputed",
        entity_type="product",
        entity_id=product.id,
        changes={"score": snapshot.score, "band": snapshot.band.value},
    )
    db.commit()
    return {
        "product_id": str(product.id),
        "snapshot_id": str(snapshot.id),
        "score": snapshot.score,
        "band": snapshot.band.value,
        "computed_at": snapshot.computed_at.isoformat(),
    }


# ---------------------------------------------------------------------------
# SBOM analysis
# ---------------------------------------------------------------------------
@router.get("/sboms/{sbom_id}/graph")
def sbom_graph(
    sbom_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.SBOM_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    sbom = get_sbom(db, context.organisation_id, sbom_id)
    return {**dependency_graph(db, sbom), "transitive": transitive_summary(db, sbom)}


@router.get("/sboms/{sbom_id}/supply-chain")
def sbom_supply_chain(
    sbom_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.SBOM_READ))],
    db: Annotated[Session, Depends(get_db)],
    network: bool = False,
) -> dict[str, Any]:
    sbom = get_sbom(db, context.organisation_id, sbom_id)
    return supply_chain_report(db, sbom, use_network=network)


@router.get("/sboms/{sbom_id}/diff/{other_id}")
def sbom_diff(
    sbom_id: uuid.UUID,
    other_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.SBOM_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    left = get_sbom(db, context.organisation_id, sbom_id)
    right = get_sbom(db, context.organisation_id, other_id)
    if left.product_id != right.product_id:
        raise ValidationAppError("Both SBOMs must belong to the same product to be compared")
    return compare_sboms(db, left, right)


# ---------------------------------------------------------------------------
# Reachability
# ---------------------------------------------------------------------------
@router.get("/products/{product_id}/reachability/tools")
def reachability_tools(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    get_product(db, context.organisation_id, product_id)
    return semgrep_status()


@router.post("/products/{product_id}/reachability", status_code=status.HTTP_201_CREATED)
def analyse_reachability(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
    file: Annotated[UploadFile, File(description="ZIP archive of product source code")],
    sbom_id: uuid.UUID | None = None,
    run_semgrep: bool = False,
) -> dict[str, Any]:
    product = get_product(db, context.organisation_id, product_id)
    payload = file.file.read(settings.max_upload_bytes + 1)
    if len(payload) > settings.max_upload_bytes:
        raise ValidationAppError(f"Source archive exceeds the {settings.max_upload_mb} MB limit")
    if not payload:
        raise ValidationAppError("Source archive is empty")
    try:
        result = analyse_product_sources(
            db,
            product=product,
            payload=payload,
            actor_id=context.user.id,
            sbom_id=sbom_id,
            run_semgrep_scan=run_semgrep,
        )
    except ValueError as exc:
        raise ValidationAppError(str(exc)) from exc
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="reachability.analysed",
        entity_type="product",
        entity_id=product.id,
        changes={
            "files": result["files_scanned"],
            "assessments_updated": result["assessments_updated"],
        },
    )
    db.commit()
    return result


# ---------------------------------------------------------------------------
# Attack surface
# ---------------------------------------------------------------------------
@router.get("/products/{product_id}/attack-surface")
def attack_surface(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    product = get_product(db, context.organisation_id, product_id)
    return build_attack_surface(db, product)


# ---------------------------------------------------------------------------
# Remediation
# ---------------------------------------------------------------------------
class RemediationUpdate(BaseModel):
    status: RemediationStatus | None = None
    assigned_to_id: uuid.UUID | None = None
    priority: Severity | None = None
    note: str | None = Field(default=None, max_length=4000)


def _task_out(task: RemediationTask) -> dict[str, Any]:
    return {
        "id": str(task.id),
        "product_id": str(task.product_id),
        "vulnerability_id": str(task.vulnerability_id),
        "component_id": str(task.component_id) if task.component_id else None,
        "title": task.title,
        "guidance": task.guidance,
        "action": task.action.value,
        "status": task.status.value,
        "priority": task.priority.value,
        "recommended_version": task.recommended_version,
        "installed_version": task.installed_version,
        "source_url": task.source_url,
        "assigned_to_id": str(task.assigned_to_id) if task.assigned_to_id else None,
        "due_date": task.due_date.isoformat() if task.due_date else None,
        "resolved_at": task.resolved_at.isoformat() if task.resolved_at else None,
        "verified_at": task.verified_at.isoformat() if task.verified_at else None,
        "verification_note": task.verification_note,
        "created_at": task.created_at.isoformat(),
        "updated_at": task.updated_at.isoformat() if task.updated_at else None,
    }


@router.get("/remediation")
def list_remediation(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    params: Annotated[PageParams, Depends(page_params)],
    db: Annotated[Session, Depends(get_db)],
    status_filter: Annotated[RemediationStatus | None, Query(alias="status")] = None,
    product_id: uuid.UUID | None = None,
    priority: Severity | None = None,
) -> dict[str, Any]:
    query = select(RemediationTask).where(
        RemediationTask.organisation_id == context.organisation_id
    )
    if status_filter is not None:
        query = query.where(RemediationTask.status == status_filter)
    if product_id is not None:
        query = query.where(RemediationTask.product_id == product_id)
    if priority is not None:
        query = query.where(RemediationTask.priority == priority)
    total = db.execute(select(func.count()).select_from(query.subquery())).scalar_one()
    rows = db.execute(
        query.order_by(RemediationTask.created_at.desc())
        .offset(params.offset)
        .limit(params.page_size)
    ).scalars().all()
    counts = db.execute(
        select(RemediationTask.status, func.count())
        .where(RemediationTask.organisation_id == context.organisation_id)
        .group_by(RemediationTask.status)
    ).all()
    return {
        "items": [_task_out(row) for row in rows],
        "total": total,
        "page": params.page,
        "page_size": params.page_size,
        "counts": {status.value: count for status, count in counts},
    }


@router.get("/remediation/{task_id}")
def get_remediation(
    task_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    task = db.execute(
        select(RemediationTask).where(
            RemediationTask.organisation_id == context.organisation_id,
            RemediationTask.id == task_id,
        )
    ).scalar_one_or_none()
    if task is None:
        raise NotFoundError("Remediation task not found")
    return _task_out(task)


@router.patch("/remediation/{task_id}")
def update_remediation(
    task_id: uuid.UUID,
    payload: RemediationUpdate,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    task = db.execute(
        select(RemediationTask).where(
            RemediationTask.organisation_id == context.organisation_id,
            RemediationTask.id == task_id,
        )
    ).scalar_one_or_none()
    if task is None:
        raise NotFoundError("Remediation task not found")
    changes: dict[str, Any] = {}
    if payload.status is not None and payload.status is not task.status:
        changes["status"] = {"from": task.status.value, "to": payload.status.value}
        task.status = payload.status
        if payload.status in {RemediationStatus.RESOLVED, RemediationStatus.VERIFIED}:
            task.resolved_at = task.resolved_at or datetime.now(UTC)
    if payload.priority is not None:
        task.priority = payload.priority
        changes["priority"] = payload.priority.value
    if payload.assigned_to_id is not None:
        task.assigned_to_id = payload.assigned_to_id
        changes["assigned_to_id"] = str(payload.assigned_to_id)
    if payload.note:
        task.verification_note = payload.note
        changes["note"] = True
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="remediation.updated",
        entity_type="remediation_task",
        entity_id=task.id,
        changes=changes,
    )
    db.commit()
    return _task_out(task)


@router.post("/remediation/{task_id}/verify")
def verify_remediation(
    task_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    task = db.execute(
        select(RemediationTask).where(
            RemediationTask.organisation_id == context.organisation_id,
            RemediationTask.id == task_id,
        )
    ).scalar_one_or_none()
    if task is None:
        raise NotFoundError("Remediation task not found")
    outcome = verify_task(db, task)
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="remediation.verified",
        entity_type="remediation_task",
        entity_id=task.id,
        changes=outcome,
    )
    db.commit()
    return {**outcome, "task": _task_out(task)}


@router.post("/products/{product_id}/remediation/backfill")
def backfill_remediation(
    product_id: uuid.UUID,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_WRITE))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    product = get_product(db, context.organisation_id, product_id)
    rows = db.execute(
        select(ProductVulnerability, Vulnerability, SBOMComponent)
        .join(Vulnerability, Vulnerability.id == ProductVulnerability.vulnerability_id)
        .outerjoin(SBOMComponent, SBOMComponent.id == ProductVulnerability.component_id)
        .where(
            ProductVulnerability.organisation_id == context.organisation_id,
            ProductVulnerability.product_id == product.id,
            ProductVulnerability.status != "resolved",
        )
    ).all()
    before = db.execute(
        select(func.count())
        .select_from(RemediationTask)
        .where(RemediationTask.organisation_id == context.organisation_id)
    ).scalar_one()
    for association, vulnerability, component in rows:
        create_task_for_finding(
            db,
            product=product,
            association=association,
            vulnerability=vulnerability,
            component=component,
            actor_id=context.user.id,
        )
    db.flush()
    after = db.execute(
        select(func.count())
        .select_from(RemediationTask)
        .where(RemediationTask.organisation_id == context.organisation_id)
    ).scalar_one()
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="remediation.backfilled",
        entity_type="product",
        entity_id=product.id,
        changes={"created": after - before, "candidates": len(rows)},
    )
    db.commit()
    return {"product_id": str(product.id), "candidates": len(rows), "tasks_created": after - before}


# ---------------------------------------------------------------------------
# Monitoring: sync, scheduler, source health
# ---------------------------------------------------------------------------
@router.post("/system/sync/run")
def trigger_sync(
    context: Annotated[OrgContext, Depends(require_permission(Permission.VULN_SYNC))],
    db: Annotated[Session, Depends(get_db)],
    max_products: Annotated[int | None, Query(ge=1, le=50)] = None,
) -> dict[str, Any]:
    result = run_sync_cycle(
        db,
        organisation_id=context.organisation_id,
        actor_id=context.user.id,
        trigger="manual",
        max_products=max_products or settings.scheduler_batch_products,
    )
    record_audit(
        db,
        organisation_id=context.organisation_id,
        actor=context.user,
        action="sync.cycle_run",
        entity_type="background_job",
        entity_id=result.get("job_id"),
        changes={"status": result.get("status"), "skipped": result.get("skipped")},
    )
    db.commit()
    return result


@router.get("/system/scheduler")
def scheduler_status(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    from app.services.scheduler import scheduler

    jobs = db.execute(
        select(BackgroundJob)
        .where(BackgroundJob.organisation_id == context.organisation_id)
        .order_by(BackgroundJob.created_at.desc())
        .limit(10)
    ).scalars().all()
    return {
        "scheduler": scheduler.status(),
        "jobs": [
            {
                "id": str(job.id),
                "kind": job.kind,
                "status": job.status.value,
                "progress": job.progress,
                "started_at": job.started_at.isoformat() if job.started_at else None,
                "finished_at": job.finished_at.isoformat() if job.finished_at else None,
                "error": job.error,
                "result": job.result,
            }
            for job in jobs
        ],
    }


@router.get("/system/sources/health")
def sources_health(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    statuses = source_health(db)
    return {
        "offline_mode": settings.offline_mode,
        "sources": [
            {
                "source": item.source,
                "available": item.available,
                "stale": item.stale,
                "fetched_at": item.fetched_at.isoformat() if item.fetched_at else None,
                "message": item.message,
                "cached_entries": item.cached_entries,
            }
            for item in statuses
        ],
    }


# ---------------------------------------------------------------------------
# Live events
# ---------------------------------------------------------------------------
def _event_payload(event) -> dict[str, Any]:
    return {
        "id": str(event.id),
        "type": event.event_type.value,
        "severity": event.severity.value,
        "title": event.title,
        "message": event.message,
        "payload": event.payload,
        "product_id": str(event.product_id) if event.product_id else None,
        "entity_type": event.entity_type,
        "entity_id": event.entity_id,
        "created_at": event.created_at.isoformat(),
    }


@router.get("/system/events")
def list_events(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    after: uuid.UUID | None = None,
) -> dict[str, Any]:
    if after is not None:
        events = events_after(db, organisation_id=context.organisation_id, after_id=after, limit=limit)
    else:
        events = list(reversed(recent_events(db, organisation_id=context.organisation_id, limit=limit)))
    return {"events": [_event_payload(event) for event in events]}


@router.get("/system/events/stream")
async def stream_events(
    request: Request,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
) -> StreamingResponse:
    organisation_id = context.organisation_id
    last_event_id = request.headers.get("last-event-id") or request.query_params.get("after")
    anchor: uuid.UUID | None = None
    if last_event_id:
        try:
            anchor = uuid.UUID(last_event_id)
        except ValueError:
            anchor = None

    async def event_stream():
        nonlocal anchor
        deadline = datetime.now(UTC).timestamp() + 300
        while datetime.now(UTC).timestamp() < deadline:
            if await request.is_disconnected():
                break
            batch = await asyncio.to_thread(_fetch_events, organisation_id, anchor)
            if batch:
                for event in batch:
                    anchor = uuid.UUID(event["id"])
                    yield f"id: {event['id']}\ndata: {json.dumps(event)}\n\n"
            else:
                yield ": keep-alive\n\n"
            await asyncio.sleep(2)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
    )


def _fetch_events(organisation_id: uuid.UUID, anchor: uuid.UUID | None) -> list[dict[str, Any]]:
    with SessionLocal() as db:
        events = events_after(db, organisation_id=organisation_id, after_id=anchor, limit=50)
        return [_event_payload(event) for event in events]


# ---------------------------------------------------------------------------
# Assistant
# ---------------------------------------------------------------------------
class AssistantQuestion(BaseModel):
    question: str = Field(min_length=3, max_length=2000)
    product_id: uuid.UUID | None = None


@router.post("/assistant/ask")
def ask_assistant(
    payload: AssistantQuestion,
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, Any]:
    return assistant.ask(
        db,
        organisation_id=context.organisation_id,
        question=payload.question,
        product_id=payload.product_id,
    )


@router.get("/assistant/capabilities")
def assistant_capabilities(
    context: Annotated[OrgContext, Depends(require_permission(Permission.PRODUCT_READ))],
) -> dict[str, Any]:
    return {
        "ai_enabled": settings.ollama_enabled,
        "model": settings.ollama_model if settings.ollama_enabled else None,
        "grounding_required": True,
        "intents": [
            "explain a vulnerability identifier (CVE/GHSA) recorded in this workspace",
            "explain a product risk score and its factors",
            "summarise the newest SBOM for a product",
            "summarise CRA compliance gaps",
            "list open incidents with their next deadline",
        ],
    }
