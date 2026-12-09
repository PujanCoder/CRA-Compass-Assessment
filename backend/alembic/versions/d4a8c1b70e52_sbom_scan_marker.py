"""Record when an SBOM was scanned, so comparisons can tell "clean" from "unscanned".

Revision ID: d4a8c1b70e52
Revises: c7d1a4e29f10
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "d4a8c1b70e52"
down_revision: str | None = "c7d1a4e29f10"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("sboms") as batch:
        batch.add_column(sa.Column("scanned_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("sboms") as batch:
        batch.drop_column("scanned_at")
