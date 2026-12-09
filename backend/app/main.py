"""CRA Compass FastAPI application factory."""

from __future__ import annotations

import time
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any, Callable

from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.api.deps import client_meta
from app.api.v1 import (
    assessments,
    auth,
    compliance,
    cra,
    demo,
    evidence,
    incidents,
    intelligence,
    products,
    sboms,
    system,
    vulnerabilities,
    vex,
)
from app.core.config import settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.db.init import ensure_schema
from app.db.session import SessionLocal
from app.models import *  # noqa: F401,F403 - registers all mappers
from app.services.cra_requirements import seed_requirements

logger = get_logger(__name__)
VERSION = "1.0.0"


class SlidingWindowLimiter:
    """In-process limiter.  Documented limitation: per worker, not distributed."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window: int) -> tuple[bool, int]:
        now = time.monotonic()
        bucket = self._hits[key]
        while bucket and now - bucket[0] > window:
            bucket.popleft()
        if len(bucket) >= limit:
            retry_after = int(window - (now - bucket[0])) + 1
            return False, retry_after
        bucket.append(now)
        return True, 0


limiter = SlidingWindowLimiter()


@asynccontextmanager
async def lifespan(_: FastAPI):
    configure_logging("DEBUG" if settings.debug else "INFO")
    ensure_schema()
    with SessionLocal() as db:
        try:
            seed_requirements(db)
            db.commit()
        except Exception:  # noqa: BLE001 - startup must not fail on seeding
            db.rollback()
            logger.exception("requirement_seed_failed")
    logger.info(
        "application_started",
        extra={"extra_data": {"environment": settings.environment, "offline": settings.offline_mode}},
    )
    if settings.scheduler_enabled and settings.environment != "test":
        from app.services.scheduler import scheduler

        scheduler.start()
    try:
        yield
    finally:
        from app.services.scheduler import scheduler

        if scheduler.running:
            scheduler.stop()


def create_app() -> FastAPI:
    app = FastAPI(
        title="CRA Compass API",
        version=VERSION,
        description=(
            "Product security intelligence and regulatory evidence platform for the EU Cyber "
            "Resilience Act. Public vulnerability sources only; no paid API is required."
        ),
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "X-Org-Id", "X-Request-Id"],
        expose_headers=["X-Request-Id", "X-Report-Disclaimer"],
        max_age=600,
    )

    @app.middleware("http")
    async def security_middleware(request: Request, call_next: Callable) -> Response:
        request_id = request.headers.get("x-request-id") or str(uuid.uuid4())
        started = time.perf_counter()

        if settings.rate_limit_enabled and request.url.path not in {"/health", "/api/health"}:
            meta = client_meta(request)
            is_auth = request.url.path.startswith(f"{settings.api_v1_prefix}/auth/")
            limit = settings.auth_rate_limit_requests if is_auth else settings.rate_limit_requests
            key = f"{meta.ip_address or 'unknown'}:{'auth' if is_auth else 'api'}"
            allowed, retry_after = limiter.check(key, limit, settings.rate_limit_window_seconds)
            if not allowed:
                limited = JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content={
                        "error": {
                            "code": "rate_limited",
                            "message": "Too many requests. Please retry later.",
                        }
                    },
                )
                limited.headers["Retry-After"] = str(retry_after)
                return _apply_headers(limited, request_id)

        response: Response = await call_next(request)
        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        response.headers["X-Request-Id"] = request_id
        response = _apply_headers(response, request_id)
        if request.url.path.startswith("/api"):
            logger.info(
                "request",
                extra={
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": response.status_code,
                    "duration_ms": duration_ms,
                },
            )
        return response

    register_exception_handlers(app)

    @app.get("/health", tags=["platform"])
    def health() -> dict[str, Any]:
        database_ok = True
        try:
            with SessionLocal() as db:
                db.execute(text("SELECT 1"))
        except Exception:  # noqa: BLE001
            database_ok = False
        return {
            "status": "ok" if database_ok else "degraded",
            "version": VERSION,
            "environment": settings.environment,
            "database": "ok" if database_ok else "unavailable",
            "offline_mode": settings.offline_mode,
            "ai_enabled": settings.ollama_enabled,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    @app.get(f"{settings.api_v1_prefix}/meta", tags=["platform"])
    def meta() -> dict[str, Any]:
        return {
            "name": settings.app_name,
            "version": VERSION,
            "capabilities": {
                "sbom_upload": True,
                "sbom_generation": True,
                "vulnerability_sources": ["osv", "nvd", "kev", "epss"],
                "vex_formats": ["cyclonedx", "csaf"],
                "report_formats": ["pdf", "json"],
                "ai_required": False,
                "paid_api_required": False,
                "offline_mode": settings.offline_mode,
            },
            "limits": {
                "max_upload_mb": settings.max_upload_mb,
                "max_sbom_components": settings.max_sbom_components,
                "rate_limit_requests": settings.rate_limit_requests,
                "rate_limit_window_seconds": settings.rate_limit_window_seconds,
            },
            "disclaimers": [
                "CRA Compass does not provide legal advice and does not certify compliance.",
                "Exploitability assessments state what the evidence supports, not runtime proof.",
                "Vulnerability data is attributed to its public source and may be stale when offline.",
            ],
        }

    prefix = settings.api_v1_prefix
    app.include_router(auth.router, prefix=prefix)
    app.include_router(auth.org_router, prefix=prefix)
    app.include_router(products.router, prefix=prefix)
    app.include_router(sboms.router, prefix=prefix)
    app.include_router(vulnerabilities.router, prefix=prefix)
    app.include_router(assessments.router, prefix=prefix)
    app.include_router(vex.router, prefix=prefix)
    app.include_router(evidence.router, prefix=prefix)
    app.include_router(compliance.router, prefix=prefix)
    app.include_router(cra.router, prefix=prefix)
    app.include_router(incidents.router, prefix=prefix)
    app.include_router(system.router, prefix=prefix)
    app.include_router(intelligence.router, prefix=prefix)
    app.include_router(demo.router, prefix=prefix)
    return app


def _apply_headers(response: Response, request_id: str) -> Response:
    response.headers["X-Request-Id"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    if not response.headers.get("Content-Security-Policy"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
    if settings.cookie_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


app = create_app()
