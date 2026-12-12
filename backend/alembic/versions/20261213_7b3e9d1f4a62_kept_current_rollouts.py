"""Kept-current products and the Patch Tuesday rollout checklist

Revision ID: 7b3e9d1f4a62
Revises: 4d8a6c2e9f17
Create Date: 2026-12-13
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "7b3e9d1f4a62"
down_revision: str | None = "4d8a6c2e9f17"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("products", sa.Column("update_window_days", sa.Integer(), nullable=True))
    op.create_table(
        "patch_rollouts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("release", sa.String(length=16), nullable=False),
        sa.Column("product_id", sa.Integer(), nullable=False),
        sa.Column("done_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("done_by", sa.Integer(), nullable=True),
        sa.Column("note", sa.String(length=300), server_default="", nullable=False),
        sa.ForeignKeyConstraint(
            ["product_id"], ["products.id"], name=op.f("fk_patch_rollouts_product_id_products"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["done_by"], ["users.id"], name=op.f("fk_patch_rollouts_done_by_users"), ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_patch_rollouts")),
        sa.UniqueConstraint("release", "product_id", name="uq_patch_rollouts_release_product"),
    )
    op.create_index(op.f("ix_patch_rollouts_release"), "patch_rollouts", ["release"])


def downgrade() -> None:
    op.drop_index(op.f("ix_patch_rollouts_release"), table_name="patch_rollouts")
    op.drop_table("patch_rollouts")
    op.drop_column("products", "update_window_days")
