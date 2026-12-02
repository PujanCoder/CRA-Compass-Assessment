"""Continuous intelligence: risk snapshots, remediation tasks, security events.

Adds the tables and columns used by the contextual risk model, remediation
tracking, the security event stream, product criticality/exposure and the
compliance verification levels.

Revision ID: c7d1a4e29f10
Revises: b0ae707e8ccb
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy import Text
from sqlalchemy.dialects import postgresql

JSONType = sa.JSON().with_variant(postgresql.JSONB(astext_type=Text()), "postgresql")

revision: str = "c7d1a4e29f10"
down_revision: str | None = "b0ae707e8ccb"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("products") as batch:
        batch.add_column(
            sa.Column(
                "criticality",
                sa.Enum(
                    "low",
                    "medium",
                    "high",
                    "critical",
                    name="productcriticality",
                    native_enum=False,
                    length=48,
                ),
                nullable=False,
                server_default="medium",
            )
        )
        batch.add_column(
            sa.Column("internet_exposed", sa.Boolean(), nullable=False, server_default=sa.false())
        )

    with op.batch_alter_table("compliance_mappings") as batch:
        batch.add_column(
            sa.Column(
                "verification_level",
                sa.Enum(
                    "not_assessed",
                    "self_declared",
                    "evidence_submitted",
                    "technically_verified",
                    "independently_assessed",
                    name="verificationlevel",
                    native_enum=False,
                    length=48,
                ),
                nullable=False,
                server_default="not_assessed",
            )
        )
        batch.add_column(sa.Column("responsible_person", sa.String(length=200), nullable=True))
        batch.add_column(sa.Column("last_reviewed_at", sa.DateTime(timezone=True), nullable=True))

    op.create_table(
        "product_risk_snapshots",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organisation_id", sa.Uuid(), sa.ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("product_id", sa.Uuid(), sa.ForeignKey("products.id", ondelete="CASCADE"), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column(
            "band",
            sa.Enum("critical", "high", "medium", "low", "info", name="riskband", native_enum=False, length=48),
            nullable=False,
        ),
        sa.Column("factors", JSONType, nullable=False),
        sa.Column("explanation", JSONType, nullable=False),
        sa.Column("recommendations", JSONType, nullable=False),
        sa.Column("vulnerability_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("kev_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("critical_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("unresolved_assessments", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("trigger", sa.String(length=60), nullable=False, server_default="manual"),
        sa.Column("computed_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_product_risk_snapshots_organisation_id", "product_risk_snapshots", ["organisation_id"])
    op.create_index("ix_product_risk_snapshots_product_id", "product_risk_snapshots", ["product_id"])
    op.create_index("ix_risk_snapshot_product_time", "product_risk_snapshots", ["product_id", "computed_at"])
    op.create_index("ix_risk_snapshot_org_time", "product_risk_snapshots", ["organisation_id", "computed_at"])

    op.create_table(
        "remediation_tasks",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organisation_id", sa.Uuid(), sa.ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("product_id", sa.Uuid(), sa.ForeignKey("products.id", ondelete="CASCADE"), nullable=False),
        sa.Column("vulnerability_id", sa.Uuid(), sa.ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False),
        sa.Column("component_id", sa.Uuid(), sa.ForeignKey("sbom_components.id", ondelete="SET NULL"), nullable=True),
        sa.Column("product_vulnerability_id", sa.Uuid(), sa.ForeignKey("product_vulnerabilities.id", ondelete="SET NULL"), nullable=True),
        sa.Column("dedupe_key", sa.String(length=200), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("guidance", sa.Text(), nullable=False),
        sa.Column(
            "action",
            sa.Enum("upgrade", "patch", "mitigate", "replace", "accept", name="remediationaction", native_enum=False, length=48),
            nullable=False,
            server_default="upgrade",
        ),
        sa.Column(
            "status",
            sa.Enum(
                "open",
                "in_progress",
                "blocked",
                "resolved",
                "verified",
                "accepted_risk",
                "withdrawn",
                name="remediationstatus",
                native_enum=False,
                length=48,
            ),
            nullable=False,
            server_default="open",
        ),
        sa.Column(
            "priority",
            sa.Enum("critical", "high", "medium", "low", "none", "unknown", name="severity", native_enum=False, length=48),
            nullable=False,
            server_default="medium",
        ),
        sa.Column("recommended_version", sa.String(length=100), nullable=True),
        sa.Column("installed_version", sa.String(length=100), nullable=True),
        sa.Column("source_url", sa.String(length=500), nullable=True),
        sa.Column("assigned_to_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("due_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verification_note", sa.Text(), nullable=True),
        sa.Column("external_ref", sa.String(length=200), nullable=True),
        sa.Column("created_by_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("dedupe_key", name="uq_remediation_dedupe"),
    )
    op.create_index("ix_remediation_tasks_organisation_id", "remediation_tasks", ["organisation_id"])
    op.create_index("ix_remediation_tasks_product_id", "remediation_tasks", ["product_id"])
    op.create_index("ix_remediation_tasks_vulnerability_id", "remediation_tasks", ["vulnerability_id"])
    op.create_index("ix_remediation_org_status", "remediation_tasks", ["organisation_id", "status"])
    op.create_index("ix_remediation_product", "remediation_tasks", ["product_id", "status"])

    op.create_table(
        "security_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organisation_id", sa.Uuid(), sa.ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False),
        sa.Column(
            "event_type",
            sa.Enum(
                "vulnerability_discovered",
                "kev_match",
                "risk_changed",
                "remediation_created",
                "remediation_verified",
                "sync_completed",
                "incident_deadline",
                "compliance_gap",
                "system",
                name="securityeventtype",
                native_enum=False,
                length=48,
            ),
            nullable=False,
        ),
        sa.Column(
            "severity",
            sa.Enum("critical", "high", "medium", "low", "none", "unknown", name="severity", native_enum=False, length=48),
            nullable=False,
            server_default="low",
        ),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("payload", JSONType, nullable=False),
        sa.Column("product_id", sa.Uuid(), sa.ForeignKey("products.id", ondelete="CASCADE"), nullable=True),
        sa.Column("entity_type", sa.String(length=60), nullable=True),
        sa.Column("entity_id", sa.String(length=80), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_security_events_organisation_id", "security_events", ["organisation_id"])
    op.create_index("ix_security_event_org_time", "security_events", ["organisation_id", "created_at"])
    op.create_index("ix_security_event_type", "security_events", ["event_type"])


def downgrade() -> None:
    op.drop_table("security_events")
    op.drop_table("remediation_tasks")
    op.drop_table("product_risk_snapshots")
    with op.batch_alter_table("compliance_mappings") as batch:
        batch.drop_column("last_reviewed_at")
        batch.drop_column("responsible_person")
        batch.drop_column("verification_level")
    with op.batch_alter_table("products") as batch:
        batch.drop_column("internet_exposed")
        batch.drop_column("criticality")
