"""Service status: providers, components and status periods (portal-measured uptime)

Revision ID: 5c1a7e3d9b20
Revises: 2f6b8e4c1d93
Create Date: 2026-12-17
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "5c1a7e3d9b20"
down_revision: str | None = "2f6b8e4c1d93"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "service_providers",
        sa.Column("key", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("page_url", sa.String(length=500), nullable=False),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column(
            "incidents",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("key", name=op.f("pk_service_providers")),
    )
    op.create_table(
        "service_components",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("provider_key", sa.String(length=32), nullable=False),
        sa.Column("key", sa.String(length=200), nullable=False),
        sa.Column("name", sa.String(length=300), nullable=False),
        sa.Column("group_name", sa.String(length=200), nullable=True),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("note", sa.Text(), nullable=True),
        sa.Column("status_since", sa.DateTime(timezone=True), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retired", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.ForeignKeyConstraint(
            ["provider_key"],
            ["service_providers.key"],
            name=op.f("fk_service_components_provider_key_service_providers"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_service_components")),
    )
    op.create_index(op.f("ix_service_components_provider_key"), "service_components", ["provider_key"], unique=False)
    op.create_index("uq_service_components_provider_key", "service_components", ["provider_key", "key"], unique=True)
    op.create_table(
        "service_status_periods",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("component_id", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["component_id"],
            ["service_components.id"],
            name=op.f("fk_service_status_periods_component_id_service_components"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_service_status_periods")),
    )
    op.create_index(
        "ix_service_status_periods_component_started",
        "service_status_periods",
        ["component_id", "started_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("service_status_periods")
    op.drop_table("service_components")
    op.drop_table("service_providers")
