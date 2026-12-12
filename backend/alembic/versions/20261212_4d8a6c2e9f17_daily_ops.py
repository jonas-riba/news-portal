"""Daily operations: duplicate cyberattack reports, owner and ticket per vulnerability

Revision ID: 4d8a6c2e9f17
Revises: 9c4e2b7d1a35
Create Date: 2026-12-12
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "4d8a6c2e9f17"
down_revision: str | None = "9c4e2b7d1a35"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("incidents", sa.Column("duplicate_of_id", sa.Integer(), nullable=True))
    op.create_foreign_key(
        op.f("fk_incidents_duplicate_of_id_incidents"),
        "incidents",
        "incidents",
        ["duplicate_of_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(op.f("ix_incidents_duplicate_of_id"), "incidents", ["duplicate_of_id"])
    op.create_table(
        "vulnerability_assignments",
        sa.Column("vulnerability_id", sa.Integer(), nullable=False),
        sa.Column("owner", sa.String(length=100), server_default="", nullable=False),
        sa.Column("ticket", sa.String(length=300), server_default="", nullable=False),
        sa.Column("updated_by", sa.Integer(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["vulnerability_id"],
            ["vulnerabilities.id"],
            name=op.f("fk_vulnerability_assignments_vulnerability_id_vulnerabilities"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["updated_by"],
            ["users.id"],
            name=op.f("fk_vulnerability_assignments_updated_by_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("vulnerability_id", name=op.f("pk_vulnerability_assignments")),
    )
    op.create_index(
        "ix_vulnerability_assignments_owner_lower",
        "vulnerability_assignments",
        [sa.text("lower(owner)")],
    )


def downgrade() -> None:
    op.drop_index("ix_vulnerability_assignments_owner_lower", table_name="vulnerability_assignments")
    op.drop_table("vulnerability_assignments")
    op.drop_index(op.f("ix_incidents_duplicate_of_id"), table_name="incidents")
    op.drop_constraint(op.f("fk_incidents_duplicate_of_id_incidents"), "incidents", type_="foreignkey")
    op.drop_column("incidents", "duplicate_of_id")
