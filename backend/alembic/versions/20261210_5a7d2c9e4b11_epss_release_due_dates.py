"""EPSS scores and the Microsoft release (Patch Tuesday) per vulnerability

Revision ID: 5a7d2c9e4b11
Revises: 3c8e1d2a7b54
Create Date: 2026-12-10
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "5a7d2c9e4b11"
down_revision: str | None = "3c8e1d2a7b54"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("vulnerabilities", sa.Column("msrc_release", sa.String(length=16), nullable=True))
    op.add_column("vulnerabilities", sa.Column("epss_score", sa.Float(), nullable=True))
    op.add_column("vulnerabilities", sa.Column("epss_percentile", sa.Float(), nullable=True))
    op.add_column("vulnerabilities", sa.Column("epss_date", sa.Date(), nullable=True))
    op.create_index(op.f("ix_vulnerabilities_msrc_release"), "vulnerabilities", ["msrc_release"], unique=False)
    # Existing MSRC records: the release is the month of MSRC's first publication ("2026-Nov").
    # New and re-downloaded records carry the exact release document id (see app/vulns/msrc.py).
    op.execute(
        """
        UPDATE vulnerabilities
           SET msrc_release = to_char((source_data->'msrc'->>'published')::timestamptz AT TIME ZONE 'UTC', 'YYYY-Mon')
         WHERE source_data ? 'msrc' AND source_data->'msrc'->>'published' IS NOT NULL
        """
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_vulnerabilities_msrc_release"), table_name="vulnerabilities")
    op.drop_column("vulnerabilities", "epss_date")
    op.drop_column("vulnerabilities", "epss_percentile")
    op.drop_column("vulnerabilities", "epss_score")
    op.drop_column("vulnerabilities", "msrc_release")
