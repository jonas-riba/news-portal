"""Microsoft 365 tenant: service health / message center, Defender exposure, Intune versions, Entra users

Revision ID: 7e3b1f6a2c90
Revises: 5a7d2c9e4b11
Create Date: 2026-12-10
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "7e3b1f6a2c90"
down_revision: str | None = "5a7d2c9e4b11"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "tenant_items",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("external_id", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=1000), nullable=False),
        sa.Column("services", postgresql.ARRAY(sa.String(length=200)), server_default="{}", nullable=False),
        sa.Column("category", sa.String(length=64), nullable=True),
        sa.Column("severity", sa.String(length=32), nullable=True),
        sa.Column("status", sa.String(length=64), nullable=True),
        sa.Column("feature", sa.String(length=300), nullable=True),
        sa.Column("is_major_change", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("is_resolved", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("action_required_by", sa.DateTime(timezone=True), nullable=True),
        sa.Column("start_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("end_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_modified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("summary", sa.Text(), server_default="", nullable=False),
        sa.Column("body_text", sa.Text(), server_default="", nullable=False),
        sa.Column("tags", postgresql.ARRAY(sa.String(length=200)), server_default="{}", nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_tenant_items")),
    )
    op.create_index("uq_tenant_items_kind_external", "tenant_items", ["kind", "external_id"], unique=True)
    op.create_index(op.f("ix_tenant_items_last_modified_at"), "tenant_items", ["last_modified_at"], unique=False)
    op.create_index(op.f("ix_tenant_items_first_seen_at"), "tenant_items", ["first_seen_at"], unique=False)

    op.create_table(
        "device_exposure",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("devices", sa.Integer(), nullable=False),
        sa.Column("products", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("fixing_kbs", postgresql.ARRAY(sa.String(length=32)), server_default="{}", nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("cve_id", name=op.f("pk_device_exposure")),
    )

    op.add_column(
        "products", sa.Column("version_source", sa.String(length=16), server_default="manual", nullable=False)
    )
    op.add_column(
        "products",
        sa.Column("intune_patterns", postgresql.ARRAY(sa.String(length=200)), server_default="{}", nullable=False),
    )
    op.add_column(
        "products",
        sa.Column(
            "version_devices",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
    )
    op.add_column("products", sa.Column("versions_synced_at", sa.DateTime(timezone=True), nullable=True))

    op.add_column("users", sa.Column("auth_provider", sa.String(length=16), server_default="local", nullable=False))
    op.add_column("users", sa.Column("external_id", sa.String(length=64), nullable=True))
    op.add_column("users", sa.Column("display_name", sa.String(length=200), nullable=True))
    op.add_column("users", sa.Column("email", sa.String(length=320), nullable=True))
    op.create_unique_constraint(op.f("uq_users_external_id"), "users", ["external_id"])


def downgrade() -> None:
    op.drop_constraint(op.f("uq_users_external_id"), "users", type_="unique")
    for col in ("email", "display_name", "external_id", "auth_provider"):
        op.drop_column("users", col)
    for col in ("versions_synced_at", "version_devices", "intune_patterns", "version_source"):
        op.drop_column("products", col)
    op.drop_table("device_exposure")
    op.drop_index(op.f("ix_tenant_items_first_seen_at"), table_name="tenant_items")
    op.drop_index(op.f("ix_tenant_items_last_modified_at"), table_name="tenant_items")
    op.drop_index("uq_tenant_items_kind_external", table_name="tenant_items")
    op.drop_table("tenant_items")
