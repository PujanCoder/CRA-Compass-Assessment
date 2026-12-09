"""CRA applicability screening, Annex classification and the release gate.

Revision ID: e1f2a3b4c5d6
Revises: d4a8c1b70e52
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from app.models.types import JSONType

revision: str = "e1f2a3b4c5d6"
down_revision: str | None = "d4a8c1b70e52"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "cra_product_categories",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("code", sa.String(length=80), nullable=False),
        sa.Column("annex", sa.String(length=10), nullable=False),
        sa.Column("annex_class", sa.String(length=10), nullable=True),
        sa.Column("item_number", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=500), nullable=False),
        sa.Column("keywords", JSONType, nullable=False),
        sa.Column("source_url", sa.String(length=500), nullable=False),
        sa.Column("document_version", sa.String(length=80), nullable=False),
        sa.Column("last_verified_at", sa.Date(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("code", name="uq_cra_category_code"),
    )

    op.create_table(
        "product_cra_profiles",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "organisation_id",
            sa.Uuid(),
            sa.ForeignKey("organisations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("product_id", sa.Uuid(), sa.ForeignKey("products.id", ondelete="CASCADE"), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("is_current", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("economic_operator_role", sa.String(length=40), nullable=False),
        sa.Column("product_nature", sa.String(length=20), nullable=False),
        sa.Column("has_data_connection", sa.Boolean(), nullable=False),
        sa.Column("placed_on_eu_market", sa.Boolean(), nullable=False),
        sa.Column("commercial_activity", sa.Boolean(), nullable=False),
        sa.Column("remote_data_processing", sa.Boolean(), nullable=False),
        sa.Column("foss_not_monetised", sa.Boolean(), nullable=False),
        sa.Column("excluded_mdr", sa.Boolean(), nullable=False),
        sa.Column("excluded_ivdr", sa.Boolean(), nullable=False),
        sa.Column("excluded_vehicles", sa.Boolean(), nullable=False),
        sa.Column("excluded_aviation", sa.Boolean(), nullable=False),
        sa.Column("excluded_marine", sa.Boolean(), nullable=False),
        sa.Column("excluded_spare_parts", sa.Boolean(), nullable=False),
        sa.Column("excluded_national_security", sa.Boolean(), nullable=False),
        sa.Column(
            "category_id",
            sa.Uuid(),
            sa.ForeignKey("cra_product_categories.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("harmonised_standards_applied", sa.Boolean(), nullable=True),
        sa.Column("foss_documentation_public", sa.Boolean(), nullable=False),
        sa.Column(
            "applicability",
            sa.Enum(
                "in_scope",
                "out_of_scope",
                "needs_review",
                name="craapplicability",
                native_enum=False,
                length=48,
            ),
            nullable=False,
        ),
        sa.Column(
            "classification",
            sa.Enum(
                "default",
                "important_class_i",
                "important_class_ii",
                "critical",
                "needs_review",
                name="craclassification",
                native_enum=False,
                length=48,
            ),
            nullable=False,
        ),
        sa.Column(
            "conformity_route",
            sa.Enum(
                "internal_control",
                "eu_type_examination",
                "full_quality_assurance",
                "certification_scheme",
                "not_applicable",
                "undetermined",
                name="conformityroute",
                native_enum=False,
                length=48,
            ),
            nullable=False,
        ),
        sa.Column(
            "confidence",
            sa.Enum(
                "high", "medium", "low", "unknown", name="confidence", native_enum=False, length=48
            ),
            nullable=False,
        ),
        sa.Column("reasoning", JSONType, nullable=False),
        sa.Column("open_questions", JSONType, nullable=False),
        sa.Column("missing_information", JSONType, nullable=False),
        sa.Column(
            "review_status",
            sa.Enum(
                "pending",
                "approved",
                "rejected",
                "changes_requested",
                name="reviewstatus",
                native_enum=False,
                length=48,
            ),
            nullable=False,
        ),
        sa.Column("reviewed_by_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reviewer_notes", sa.Text(), nullable=True),
        sa.Column("created_by_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("source_url", sa.String(length=500), nullable=False),
        sa.Column("source_document_version", sa.String(length=80), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("product_id", "version", name="uq_cra_profile_version"),
    )
    op.create_index("ix_product_cra_profiles_organisation_id", "product_cra_profiles", ["organisation_id"])
    op.create_index("ix_product_cra_profiles_product_id", "product_cra_profiles", ["product_id"])
    op.create_index(
        "ix_cra_profile_org_product",
        "product_cra_profiles",
        ["organisation_id", "product_id", "is_current"],
    )

    op.create_table(
        "release_policies",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "organisation_id",
            sa.Uuid(),
            sa.ForeignKey("organisations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("require_sbom", sa.Boolean(), nullable=False),
        sa.Column("require_scanned_sbom", sa.Boolean(), nullable=False),
        sa.Column("max_critical", sa.Integer(), nullable=False),
        sa.Column("max_high", sa.Integer(), nullable=False),
        sa.Column("max_kev", sa.Integer(), nullable=False),
        sa.Column("min_requirement_coverage", sa.Integer(), nullable=False),
        sa.Column("require_no_overdue_remediation", sa.Boolean(), nullable=False),
        sa.Column("require_reviewer_approval", sa.Boolean(), nullable=False),
        sa.Column("created_by_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("organisation_id", "name", name="uq_release_policy_name"),
    )
    op.create_index("ix_release_policies_organisation_id", "release_policies", ["organisation_id"])

    op.create_table(
        "release_assessments",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "organisation_id",
            sa.Uuid(),
            sa.ForeignKey("organisations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("product_id", sa.Uuid(), sa.ForeignKey("products.id", ondelete="CASCADE"), nullable=False),
        sa.Column("product_version", sa.String(length=100), nullable=False),
        sa.Column(
            "policy_id",
            sa.Uuid(),
            sa.ForeignKey("release_policies.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "status",
            sa.Enum(
                "pending_assessment",
                "ready",
                "ready_with_accepted_risks",
                "blocked",
                "approved",
                name="releasestatus",
                native_enum=False,
                length=48,
            ),
            nullable=False,
        ),
        sa.Column("checks", JSONType, nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("metrics", JSONType, nullable=False),
        sa.Column("accepted_risks", JSONType, nullable=False),
        sa.Column("approved_by_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approval_notes", sa.Text(), nullable=True),
        sa.Column("created_by_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_release_assessments_organisation_id", "release_assessments", ["organisation_id"])
    op.create_index("ix_release_assessments_product_id", "release_assessments", ["product_id"])
    op.create_index(
        "ix_release_assessment_org_product",
        "release_assessments",
        ["organisation_id", "product_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_table("release_assessments")
    op.drop_table("release_policies")
    op.drop_table("product_cra_profiles")
    op.drop_table("cra_product_categories")
