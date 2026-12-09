"""Insights: daily metric snapshots, saved views, optional AI summaries of news

Revision ID: 9c4e2b7d1a35
Revises: 7e3b1f6a2c90
Create Date: 2026-12-11
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "9c4e2b7d1a35"
down_revision: str | None = "7e3b1f6a2c90"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "metric_snapshots",
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("values", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("taken_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("day", name=op.f("pk_metric_snapshots")),
    )
    op.create_table(
        "saved_views",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("page", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("query", sa.String(length=2000), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_saved_views_user_id_users"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_saved_views")),
    )
    op.create_index("uq_saved_views_user_page_name", "saved_views", ["user_id", "page", "name"], unique=True)
    op.add_column("articles", sa.Column("ai_summary", sa.Text(), nullable=True))
    op.add_column("articles", sa.Column("ai_summarized_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("articles", "ai_summarized_at")
    op.drop_column("articles", "ai_summary")
    op.drop_index("uq_saved_views_user_page_name", table_name="saved_views")
    op.drop_table("saved_views")
    op.drop_table("metric_snapshots")
