"""Resilient HTTP access for public vulnerability sources.

Guarantees:

* bounded timeouts and a small retry budget with exponential backoff;
* a per-source token bucket so we never hammer a public service;
* every successful response is persisted in ``vulnerability_cache`` and can be
  replayed when the network is unavailable (``OFFLINE_MODE`` or a hard
  failure), with the staleness reported to the caller instead of pretending
  the data is fresh.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.errors import ExternalSourceError
from app.core.logging import get_logger
from app.models.security import VulnerabilityCache

logger = get_logger(__name__)

USER_AGENT = "CRA-Compass/1.0 (+https://cra-compass.local; security evidence platform)"


class TokenBucket:
    def __init__(self, rate: float) -> None:
        self.rate = max(rate, 0.1)
        self.capacity = max(rate, 1.0)
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = threading.Lock()

    def take(self) -> None:
        with self._lock:
            now = time.monotonic()
            self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
            self.updated = now
            if self.tokens < 1:
                wait = (1 - self.tokens) / self.rate
                time.sleep(wait)
                self.tokens = 0
                self.updated = time.monotonic()
            else:
                self.tokens -= 1


_buckets: dict[str, TokenBucket] = {}
_buckets_lock = threading.Lock()


def _bucket(source: str) -> TokenBucket:
    with _buckets_lock:
        if source not in _buckets:
            _buckets[source] = TokenBucket(settings.http_rate_limit_per_second)
        return _buckets[source]


@dataclass(slots=True)
class SourceResponse:
    payload: Any
    fetched_at: datetime
    stale: bool
    from_cache: bool
    source_available: bool
    source: str

    @property
    def age_hours(self) -> float:
        return (datetime.now(UTC) - self.fetched_at).total_seconds() / 3600


def _hash_payload(payload: Any) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


class VulnerabilityHTTPClient:
    def __init__(self) -> None:
        self._client = httpx.Client(
            timeout=httpx.Timeout(settings.http_timeout_seconds),
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            follow_redirects=False,
        )

    def close(self) -> None:
        self._client.close()

    def request(
        self,
        db: Session,
        *,
        source: str,
        cache_key: str,
        method: str,
        url: str,
        ttl_hours: int | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        allow_stale_on_error: bool = True,
    ) -> SourceResponse:
        ttl = ttl_hours if ttl_hours is not None else settings.vulnerability_cache_ttl_hours
        cached = self._load_cache(db, source, cache_key)
        if settings.offline_mode:
            if cached:
                return SourceResponse(cached.payload, cached.fetched_at, True, True, False, source)
            raise ExternalSourceError(
                f"Offline mode is enabled and no cached {source} data exists for this query",
                details={"source": source, "cache_key": cache_key},
            )

        if cached and datetime.now(UTC) - _aware(cached.fetched_at) < timedelta(hours=ttl):
            return SourceResponse(cached.payload, _aware(cached.fetched_at), False, True, True, source)

        last_error: Exception | None = None
        for attempt in range(settings.http_max_retries + 1):
            try:
                _bucket(source).take()
                response = self._client.request(
                    method, url, params=params, json=json_body, headers=headers
                )
                if response.status_code == 429:
                    retry_after = float(response.headers.get("Retry-After", "2"))
                    time.sleep(min(retry_after, 10))
                    raise httpx.HTTPStatusError("rate limited", request=response.request, response=response)
                response.raise_for_status()
                payload = response.json()
                now = datetime.now(UTC)
                self._store_cache(db, source, cache_key, payload, now, ttl)
                return SourceResponse(payload, now, False, False, True, source)
            except (httpx.HTTPError, ValueError, json.JSONDecodeError) as exc:
                last_error = exc
                logger.warning(
                    "source_request_failed",
                    extra={"extra_data": {"source": source, "attempt": attempt, "error": str(exc)[:200]}},
                )
                if attempt < settings.http_max_retries:
                    time.sleep(1.5 ** attempt)

        if cached and allow_stale_on_error:
            logger.warning(
                "source_using_stale_cache",
                extra={"extra_data": {"source": source, "error": str(last_error)[:200]}},
            )
            return SourceResponse(cached.payload, _aware(cached.fetched_at), True, True, False, source)
        raise ExternalSourceError(
            f"Vulnerability source '{source}' is unavailable: {last_error}",
            details={"source": source, "cache_key": cache_key},
        )

    def _load_cache(self, db: Session, source: str, cache_key: str) -> VulnerabilityCache | None:
        return db.execute(
            select(VulnerabilityCache).where(
                VulnerabilityCache.source == source, VulnerabilityCache.cache_key == cache_key
            )
        ).scalar_one_or_none()

    def _store_cache(
        self, db: Session, source: str, cache_key: str, payload: Any, fetched_at: datetime, ttl: int
    ) -> None:
        entry = self._load_cache(db, source, cache_key)
        payload_hash = _hash_payload(payload)
        if entry is None:
            entry = VulnerabilityCache(
                source=source,
                cache_key=cache_key,
                payload=dict(payload) if isinstance(payload, dict) else {"value": payload},
                payload_hash=payload_hash,
                fetched_at=fetched_at,
                expires_at=fetched_at + timedelta(hours=ttl),
            )
            db.add(entry)
        else:
            entry.payload = dict(payload) if isinstance(payload, dict) else {"value": payload}
            entry.payload_hash = payload_hash
            entry.fetched_at = fetched_at
            entry.expires_at = fetched_at + timedelta(hours=ttl)
        db.flush()


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


http_client = VulnerabilityHTTPClient()
