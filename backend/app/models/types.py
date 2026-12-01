"""Dialect-aware column types.

PostgreSQL stores JSON documents as JSONB so that equality comparisons,
``DISTINCT`` and GIN indexes work; SQLite keeps its native JSON storage.
"""

from __future__ import annotations

from sqlalchemy import JSON
from sqlalchemy.dialects.postgresql import JSONB

JSONType = JSON().with_variant(JSONB(), "postgresql")
