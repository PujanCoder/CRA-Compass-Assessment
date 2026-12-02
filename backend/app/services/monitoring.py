"""Continuous vulnerability monitoring orchestration.

One *cycle* is: for each active product with an SBOM, run the correlation
pipeline, record what is new, create remediation work, refresh the product risk
snapshot and publish events.  Every cycle is a ``background_jobs`` row, so a
failed run is visible rather than silent, and a run that is still in progress
blocks a duplicate start (idempotency guard).
"""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import get_logger
from app.models.compliance import BackgroundJob
from app.models.enums import JobStatus, SecurityEventType, Severity
from app.models.product import Product, SBOM, SBOMComponent
from app.models.security import ProductVulnerability, Vulnerability
from app.services.correlation import sync_sbom_vulnerabilities
from app.services.events import publish_event
from app.services.remediation import create_task_for_finding
from app.services.risk import persist_snapshot

logger = get_logger(__name__)

JOB_KIND = "vulnerability_sync"
STALE_JOB_MINUTES = 60


def _running_job(db: Session, organisation_id: uuid.UUID) -> BackgroundJob | None:
    cutoff = datetime.now(UTC) - timedelta(minutes=STALE_JOB_MINUTES)
    return db.execute(
        select(BackgroundJob).where(
            BackgroundJob.organisation_id == organisation_id,
            BackgroundJob.kind == JOB_KIND,
            BackgroundJob.status == JobStatus.RUNNING,
            BackgroundJob.started_at >= cutoff,
        )
    ).scalars().first()


def products_to_sync(
    db: Session, organisation_id: uuid.UUID, *, limit: int | None = None
) -> list[Product]:
    query = (
        select(Product)
        .join(SBOM, SBOM.product_id == Product.id)
        .where(Product.organisation_id == organisation_id, Product.status == "active")
        .distinct()
        .order_by(Product.created_at.asc())
    )
    if limit:
        query = query.limit(limit)
    return list(db.execute(query).scalars().all())


def _association_keys(db: Session, organisation_id: uuid.UUID, product_id: uuid.UUID) -> set[tuple]:
    rows = db.execute(
        select(ProductVulnerability.vulnerability_id, ProductVulnerability.component_id).where(
            ProductVulnerability.organisation_id == organisation_id,
            ProductVulnerability.product_id == product_id,
        )
    ).all()
    return {(row[0], row[1]) for row in rows}


def sync_product(
    db: Session,
    product: Product,
    *,
    actor_id: uuid.UUID | None = None,
    trigger: str = "manual",
    query_nvd: bool | None = None,
) -> dict[str, Any]:
    sbom = db.execute(
        select(SBOM)
        .where(SBOM.organisation_id == product.organisation_id, SBOM.product_id == product.id)
        .order_by(SBOM.created_at.desc())
    ).scalars().first()
    if sbom is None:
        return {"product_id": str(product.id), "skipped": "no_sbom"}

    before = _association_keys(db, product.organisation_id, product.id)
    report = sync_sbom_vulnerabilities(
        db,
        organisation_id=product.organisation_id,
        product=product,
        sbom=sbom,
        actor_id=actor_id,
        query_nvd=settings.sync_query_nvd if query_nvd is None else query_nvd,
    )
    after_rows = db.execute(
        select(ProductVulnerability, Vulnerability, SBOMComponent)
        .join(Vulnerability, Vulnerability.id == ProductVulnerability.vulnerability_id)
        .outerjoin(SBOMComponent, SBOMComponent.id == ProductVulnerability.component_id)
        .where(
            ProductVulnerability.organisation_id == product.organisation_id,
            ProductVulnerability.product_id == product.id,
        )
    ).all()

    new_findings = 0
    tasks_created = 0
    for association, vulnerability, component in after_rows:
        key = (association.vulnerability_id, association.component_id)
        is_new = key not in before
        if is_new:
            new_findings += 1
            publish_event(
                db,
                organisation_id=product.organisation_id,
                event_type=SecurityEventType.KEV_MATCH
                if vulnerability.is_known_exploited
                else SecurityEventType.VULNERABILITY_DISCOVERED,
                severity=vulnerability.severity,
                title=f"{vulnerability.canonical_id} affects {product.name}",
                message=f"Newly associated with {component.name if component else 'a component'}"
                f"{' ' + component.version if component and component.version else ''}.",
                payload={
                    "vulnerability_id": str(vulnerability.id),
                    "canonical_id": vulnerability.canonical_id,
                    "severity": vulnerability.severity.value,
                    "known_exploited": vulnerability.is_known_exploited,
                },
                product_id=product.id,
                entity_type="vulnerability",
                entity_id=vulnerability.id,
            )
        task = create_task_for_finding(
            db,
            product=product,
            association=association,
            vulnerability=vulnerability,
            component=component,
            actor_id=actor_id,
        )
        if task is not None and is_new:
            tasks_created += 1

    snapshot = persist_snapshot(db, product, trigger=trigger)

    publish_event(
        db,
        organisation_id=product.organisation_id,
        event_type=SecurityEventType.RISK_CHANGED,
        severity=Severity.MEDIUM if snapshot.band.value in {"critical", "high"} else Severity.LOW,
        title=f"Risk snapshot for {product.name}: {snapshot.score:.1f} ({snapshot.band.value})",
        message=f"{snapshot.vulnerability_count} open finding(s), {snapshot.kev_count} KEV.",
        payload={
            "product_id": str(product.id),
            "score": snapshot.score,
            "band": snapshot.band.value,
            "trigger": trigger,
        },
        product_id=product.id,
        entity_type="product",
        entity_id=product.id,
    )

    summary = report.as_dict()
    summary.update(
        {
            "product_id": str(product.id),
            "product_name": product.name,
            "new_findings": new_findings,
            "remediation_tasks_created": tasks_created,
            "risk_score": snapshot.score,
            "risk_band": snapshot.band.value,
            "trigger": trigger,
        }
    )
    return summary


def run_sync_cycle(
    db: Session,
    *,
    organisation_id: uuid.UUID,
    actor_id: uuid.UUID | None = None,
    trigger: str = "manual",
    max_products: int | None = None,
    retry_attempts: int = 1,
    retry_backoff_seconds: float = 2.0,
) -> dict[str, Any]:
    running = _running_job(db, organisation_id)
    if running is not None:
        return {
            "skipped": "sync_already_running",
            "job_id": str(running.id),
            "started_at": running.started_at.isoformat() if running.started_at else None,
        }

    started = time.monotonic()
    job = BackgroundJob(
        organisation_id=organisation_id,
        kind=JOB_KIND,
        status=JobStatus.RUNNING,
        payload={"trigger": trigger, "max_products": max_products},
        started_at=datetime.now(UTC),
        created_by_id=actor_id,
    )
    db.add(job)
    db.commit()

    products = products_to_sync(db, organisation_id, limit=max_products)
    results: list[dict[str, Any]] = []
    errors: list[str] = []

    for product in products:
        attempt = 0
        while True:
            attempt += 1
            try:
                with db.begin_nested():
                    results.append(
                        sync_product(db, product, actor_id=actor_id, trigger=trigger)
                    )
                break
            except Exception as exc:  # noqa: BLE001 - one product must not stop the cycle
                logger.warning(
                    "product_sync_failed",
                    extra={
                        "extra_data": {
                            "product_id": str(product.id),
                            "attempt": attempt,
                            "error": str(exc)[:300],
                        }
                    },
                )
                if attempt > retry_attempts:
                    errors.append(f"{product.name}: {exc}")
                    break
                time.sleep(retry_backoff_seconds)
        job = db.get(BackgroundJob, job.id) or job
        job.progress = int(100 * len(results) / max(len(products), 1))
        db.flush()

    duration_ms = int((time.monotonic() - started) * 1000)
    job = db.get(BackgroundJob, job.id) or job
    job.status = JobStatus.FAILED if errors and not results else JobStatus.SUCCEEDED
    job.error = "; ".join(errors)[:2000] if errors else None
    job.progress = 100 if job.status == JobStatus.SUCCEEDED else job.progress
    job.finished_at = datetime.now(UTC)
    job.result = {
        "products": len(products),
        "synced": len(results),
        "new_findings": sum(item.get("new_findings", 0) for item in results),
        "vulnerabilities": sum(item.get("vulnerabilities_found", 0) for item in results),
        "kev_matches": sum(item.get("kev_matches", 0) for item in results),
        "errors": errors,
        "duration_ms": duration_ms,
        "results": results,
    }

    publish_event(
        db,
        organisation_id=organisation_id,
        event_type=SecurityEventType.SYNC_COMPLETED,
        severity=Severity.LOW if job.status == JobStatus.SUCCEEDED else Severity.MEDIUM,
        title=f"Vulnerability sync {job.status.value}: {len(results)} product(s)",
        message=f"{job.result.get('new_findings', 0)} new finding(s) across the cycle.",
        payload={"job_id": str(job.id), "duration_ms": duration_ms},
    )
    db.commit()
    return {"job_id": str(job.id), "status": job.status.value, **job.result}


def organisation_ids_with_products(db: Session) -> list[uuid.UUID]:
    return list(
        db.execute(
            select(Product.organisation_id).distinct().where(Product.status == "active")
        ).scalars().all()
    )


def due_for_sync(db: Session, organisation_id: uuid.UUID, interval_minutes: int) -> bool:
    last = db.execute(
        select(BackgroundJob)
        .where(
            BackgroundJob.organisation_id == organisation_id,
            BackgroundJob.kind == JOB_KIND,
            BackgroundJob.status == JobStatus.SUCCEEDED,
        )
        .order_by(BackgroundJob.finished_at.desc())
    ).scalars().first()
    if last is None or last.finished_at is None:
        return True
    finished = last.finished_at
    if finished.tzinfo is None:
        finished = finished.replace(tzinfo=UTC)
    return datetime.now(UTC) - finished >= timedelta(minutes=interval_minutes)
