"""Development schema bootstrap.

Production applies migrations in the deployment step; an application restart
never changes the schema there.

Development has to cope with three starting points:

* an empty database - the full migration chain is applied;
* a database created by an older build (tables exist, no revision) - it is
  stamped at the base revision and upgraded, which adds the missing columns;
* a database created from the current models (all columns present) - it is
  stamped at head so ``alembic revision --autogenerate`` keeps working.

Detecting the difference uses Alembic's schema comparison instead of a
hand-maintained list, so a new column needs no change here.
"""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect

from app.core.config import settings
from app.core.logging import get_logger
from app.db.base import Base
from app.db.session import engine

logger = get_logger(__name__)

BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
SCHEMA_ADDITIONS = {"add_table", "add_column", "add_index", "add_constraint", "add_fk"}


def _alembic_config() -> Config:
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    config.set_main_option("sqlalchemy.url", settings.database_url)
    return config


def ensure_schema() -> None:
    if settings.environment == "production":
        return

    config = _alembic_config()
    if not set(inspect(engine).get_table_names()):
        command.upgrade(config, "head")
        logger.info("schema_created", extra={"data": {"revision": "head"}})
        return

    with engine.connect() as connection:
        context = MigrationContext.configure(connection)
        current = context.get_current_revision()
        additions = [
            diff for diff in compare_metadata(context, Base.metadata) if diff[0] in SCHEMA_ADDITIONS
        ]
    # Alembic opens its own connection; release the pooled one first so SQLite
    # does not hold a read lock while the batch table rewrite runs.
    engine.dispose()

    if current is None:
        base = ScriptDirectory.from_config(config).get_base()
        if base is None:
            raise RuntimeError("alembic has no base revision to stamp")
        command.stamp(config, base)
        logger.info("schema_stamped", extra={"data": {"revision": base, "pending_changes": len(additions)}})
    elif not additions:
        return

    try:
        command.upgrade(config, "head")
    except Exception as exc:  # noqa: BLE001 - report, never crash the process
        logger.error(
            "schema_upgrade_failed",
            extra={"data": {"error": str(exc), "hint": "recreate the development database"}},
        )
