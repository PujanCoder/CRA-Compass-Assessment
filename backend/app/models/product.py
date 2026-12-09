"""Products, SBOMs, components and dependency graph models."""

from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDMixin
from app.models.core import enum_type
from app.models.enums import ProductCriticality, ProductStatus, SBOMFormat, SBOMSource, SBOMStatus
from app.models.types import JSONType


class Product(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "products"
    __table_args__ = (
        UniqueConstraint("organisation_id", "name", "version", name="uq_product_org_name_version"),
        Index("ix_product_org_status", "organisation_id", "status"),
    )

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    manufacturer: Mapped[str | None] = mapped_column(String(200))
    version: Mapped[str] = mapped_column(String(100), default="1.0.0", nullable=False)
    category: Mapped[str | None] = mapped_column(String(120))
    release_date: Mapped[date | None] = mapped_column(Date)
    development_environment: Mapped[str | None] = mapped_column(String(200))
    operating_systems: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    deployment_model: Mapped[str | None] = mapped_column(String(120))
    owner_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    technical_contact: Mapped[str | None] = mapped_column(String(320))
    status: Mapped[ProductStatus] = mapped_column(
        enum_type(ProductStatus), default=ProductStatus.ACTIVE, nullable=False
    )
    criticality: Mapped[ProductCriticality] = mapped_column(
        enum_type(ProductCriticality), default=ProductCriticality.MEDIUM, nullable=False
    )
    internet_exposed: Mapped[bool] = mapped_column(default=False, nullable=False)

    organisation = relationship("Organisation", back_populates="products")
    versions: Mapped[list[ProductVersion]] = relationship(
        back_populates="product", cascade="all, delete-orphan", order_by="ProductVersion.created_at"
    )
    sboms: Mapped[list[SBOM]] = relationship(back_populates="product", cascade="all, delete-orphan")


class ProductVersion(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "product_versions"
    __table_args__ = (UniqueConstraint("product_id", "version", name="uq_product_version"),)

    product_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[str] = mapped_column(String(100), nullable=False)
    release_date: Mapped[date | None] = mapped_column(Date)
    notes: Mapped[str | None] = mapped_column(Text)
    is_current: Mapped[bool] = mapped_column(default=False, nullable=False)

    product: Mapped[Product] = relationship(back_populates="versions")


class SBOM(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "sboms"
    __table_args__ = (Index("ix_sbom_org_product", "organisation_id", "product_id", "created_at"),)

    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    product_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("products.id", ondelete="CASCADE"), nullable=False, index=True
    )
    product_version_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("product_versions.id", ondelete="SET NULL")
    )
    format: Mapped[SBOMFormat] = mapped_column(enum_type(SBOMFormat), nullable=False)
    spec_version: Mapped[str | None] = mapped_column(String(40))
    serial_number: Mapped[str | None] = mapped_column(String(255))
    filename: Mapped[str | None] = mapped_column(String(255))
    storage_path: Mapped[str | None] = mapped_column(String(500))
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[SBOMStatus] = mapped_column(enum_type(SBOMStatus), default=SBOMStatus.PARSED, nullable=False)
    source: Mapped[SBOMSource] = mapped_column(enum_type(SBOMSource), default=SBOMSource.UPLOAD, nullable=False)
    tool: Mapped[str | None] = mapped_column(String(120))
    tool_version: Mapped[str | None] = mapped_column(String(60))
    component_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    raw_document: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    metadata_extra: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    parsed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    product: Mapped[Product] = relationship(back_populates="sboms")
    components: Mapped[list[SBOMComponent]] = relationship(
        back_populates="sbom", cascade="all, delete-orphan"
    )
    dependencies: Mapped[list[ComponentDependency]] = relationship(
        back_populates="sbom", cascade="all, delete-orphan"
    )


class SBOMComponent(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "sbom_components"
    __table_args__ = (
        UniqueConstraint("sbom_id", "identity_key", name="uq_component_sbom_identity"),
        Index("ix_component_org_name", "organisation_id", "name"),
        Index("ix_component_purl", "purl"),
    )

    sbom_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sboms.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    bom_ref: Mapped[str | None] = mapped_column(String(255))
    identity_key: Mapped[str] = mapped_column(String(600), nullable=False)
    name: Mapped[str] = mapped_column(String(300), nullable=False)
    version: Mapped[str | None] = mapped_column(String(150))
    purl: Mapped[str | None] = mapped_column(String(600))
    ecosystem: Mapped[str | None] = mapped_column(String(60), index=True)
    supplier: Mapped[str | None] = mapped_column(String(300))
    licenses: Mapped[list[str]] = mapped_column(JSONType, default=list, nullable=False)
    hashes: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    component_type: Mapped[str | None] = mapped_column(String(60))
    scope: Mapped[str | None] = mapped_column(String(40))
    metadata_extra: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)

    sbom: Mapped[SBOM] = relationship(back_populates="components")


class ComponentDependency(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "component_dependencies"
    __table_args__ = (
        UniqueConstraint("sbom_id", "from_component_id", "to_component_id", name="uq_dependency_edge"),
        Index("ix_dependency_to", "to_component_id"),
    )

    sbom_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sboms.id", ondelete="CASCADE"), nullable=False, index=True
    )
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    from_component_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("sbom_components.id", ondelete="CASCADE")
    )
    to_component_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sbom_components.id", ondelete="CASCADE"), nullable=False
    )
    relationship_type: Mapped[str] = mapped_column(String(40), default="depends_on", nullable=False)

    sbom: Mapped[SBOM] = relationship(back_populates="dependencies")