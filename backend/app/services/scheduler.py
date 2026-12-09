"""In-process scheduler for continuous monitoring.

A single daemon thread wakes on an interval, finds organisations whose last
successful sync is older than the configured interval, and runs a sync cycle
for each.  It is deliberately small: one thread, one session per tick, all work
recorded in ``background_jobs``.  For multi-replica deployments the same cycle
can be triggered from an external scheduler through ``POST /system/sync/run``;
the job guard prevents concurrent duplicates per organisation.
"""

from __future__ import annotations

import threading
from datetime import UTC, datetime
from typing import Any

from app.core.config import settings
from app.core.logging import get_logger
from app.db.session import SessionLocal
from app.services.monitoring import (
    due_for_sync,
    organisation_ids_with_products,
    run_sync_cycle,
)

logger = get_logger(__name__)


class SyncScheduler:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_tick_at: datetime | None = None
        self.last_result: dict[str, Any] | None = None
        self.ticks = 0
        self.failures = 0

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="cra-compass-scheduler", daemon=True)
        self._thread.start()
        logger.info(
            "scheduler_started",
            extra={"extra_data": {"interval_minutes": settings.scheduler_interval_minutes}},
        )

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None
        logger.info("scheduler_stopped")

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # -- work --------------------------------------------------------------
    def _loop(self) -> None:
        if self._stop.wait(settings.scheduler_startup_delay_seconds):
            return
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - the loop must survive any tick failure
                self.failures += 1
                logger.exception("scheduler_tick_failed")
            self._stop.wait(settings.scheduler_interval_minutes * 60)

    def tick(self) -> dict[str, Any]:
        """One pass over every organisation that is due for a sync."""
        summary: dict[str, Any] = {"organisations": 0, "ran": 0, "skipped": 0, "errors": []}
        with SessionLocal() as db:
            for organisation_id in organisation_ids_with_products(db):
                summary["organisations"] += 1
                if not due_for_sync(db, organisation_id, settings.scheduler_interval_minutes):
                    summary["skipped"] += 1
                    continue
                try:
                    result = run_sync_cycle(
                        db,
                        organisation_id=organisation_id,
                        trigger="scheduler",
                        max_products=settings.scheduler_batch_products,
                        retry_backoff_seconds=5.0,
                    )
                    summary["ran"] += 1
                    summary.setdefault("results", []).append(result)
                except Exception as exc:  # noqa: BLE001 - one organisation must not stop the tick
                    db.rollback()
                    summary["errors"].append(f"{organisation_id}: {exc}")
                    logger.exception("scheduler_cycle_failed")
        self.ticks += 1
        self.last_tick_at = datetime.now(UTC)
        self.last_result = summary
        return summary

    def status(self) -> dict[str, Any]:
        return {
            "enabled": settings.scheduler_enabled,
            "running": self.running,
            "interval_minutes": settings.scheduler_interval_minutes,
            "startup_delay_seconds": settings.scheduler_startup_delay_seconds,
            "batch_products": settings.scheduler_batch_products,
            "ticks": self.ticks,
            "failures": self.failures,
            "last_tick_at": self.last_tick_at.isoformat() if self.last_tick_at else None,
            "last_result": self.last_result,
        }


scheduler = SyncScheduler()
