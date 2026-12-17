"""Remove user accounts: no sign-in, no sessions, one shared read/bookmark state

Access is controlled in front of the portal (for example a NetBird proxy), so the portal keeps no users.
Read and bookmark state of all former users is merged (read/bookmarked by anyone stays so), saved views
are kept (on a duplicate page + name the oldest wins), and the "changed by" columns are dropped.

Revision ID: 2f6b8e4c1d93
Revises: 7b3e9d1f4a62
Create Date: 2026-12-17
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision: str = "2f6b8e4c1d93"
down_revision: str | None = "7b3e9d1f4a62"
branch_labels = None
depends_on = None

# (table, column, foreign key name) of every "changed by" reference to users.
USER_REFS = [
    ("app_settings", "updated_by", "fk_app_settings_updated_by_users"),
    ("collection_runs", "requested_by", "fk_collection_runs_requested_by_users"),
    ("vulnerability_triage", "updated_by", "fk_vulnerability_triage_updated_by_users"),
    ("vulnerability_assignments", "updated_by", "fk_vulnerability_assignments_updated_by_users"),
    ("patch_rollouts", "done_by", "fk_patch_rollouts_done_by_users"),
]


def upgrade() -> None:
    op.create_table(
        "article_state",
        sa.Column("article_id", sa.Integer(), nullable=False),
        sa.Column("is_read", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_bookmarked", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("bookmarked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["article_id"], ["articles.id"], name=op.f("fk_article_state_article_id_articles"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("article_id", name=op.f("pk_article_state")),
    )
    op.execute(
        """
        INSERT INTO article_state (article_id, is_read, read_at, is_bookmarked, bookmarked_at)
        SELECT article_id, bool_or(is_read), max(read_at), bool_or(is_bookmarked), max(bookmarked_at)
        FROM article_user_state GROUP BY article_id
        """
    )
    op.drop_table("article_user_state")

    op.execute(
        """
        DELETE FROM saved_views v USING saved_views older
        WHERE v.page = older.page AND v.name = older.name AND older.id < v.id
        """
    )
    op.drop_index("uq_saved_views_user_page_name", table_name="saved_views")
    op.drop_constraint("fk_saved_views_user_id_users", "saved_views", type_="foreignkey")
    op.drop_column("saved_views", "user_id")
    op.create_index("uq_saved_views_page_name", "saved_views", ["page", "name"], unique=True)

    for table, column, fk in USER_REFS:
        op.drop_constraint(fk, table, type_="foreignkey")
        op.drop_column(table, column)

    op.drop_index(op.f("ix_user_sessions_user_id"), table_name="user_sessions")
    op.drop_index(op.f("ix_user_sessions_expires_at"), table_name="user_sessions")
    op.drop_table("user_sessions")
    op.drop_index("ix_login_attempts_username_attempted_at", table_name="login_attempts")
    op.drop_index(op.f("ix_login_attempts_attempted_at"), table_name="login_attempts")
    op.drop_table("login_attempts")
    op.drop_index("uq_users_username_lower", table_name="users")
    op.drop_table("users")


def downgrade() -> None:
    """Restores the account tables with one password-less "admin" (set a password with
    `python -m app.cli reset-password admin` of the older version) who owns the shared state."""
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=32), server_default="admin", nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("password_changed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("auth_provider", sa.String(length=16), server_default="local", nullable=False),
        sa.Column("external_id", sa.String(length=64), nullable=True),
        sa.Column("display_name", sa.String(length=200), nullable=True),
        sa.Column("email", sa.String(length=320), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("external_id", name=op.f("uq_users_external_id")),
    )
    op.create_index("uq_users_username_lower", "users", [sa.literal_column("lower(username)")], unique=True)
    op.create_table(
        "login_attempts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("ip", sa.String(length=64), nullable=True),
        sa.Column("succeeded", sa.Boolean(), nullable=False),
        sa.Column("attempted_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_login_attempts")),
    )
    op.create_index(op.f("ix_login_attempts_attempted_at"), "login_attempts", ["attempted_at"], unique=False)
    op.create_index(
        "ix_login_attempts_username_attempted_at", "login_attempts", ["username", "attempted_at"], unique=False
    )
    op.create_table(
        "user_sessions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("csrf_token", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("absolute_expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ip", sa.String(length=64), nullable=True),
        sa.Column("user_agent", sa.String(length=512), nullable=True),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_user_sessions_user_id_users"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_user_sessions")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_user_sessions_token_hash")),
    )
    op.create_index(op.f("ix_user_sessions_expires_at"), "user_sessions", ["expires_at"], unique=False)
    op.create_index(op.f("ix_user_sessions_user_id"), "user_sessions", ["user_id"], unique=False)
    op.execute("INSERT INTO users (id, username, password_hash, role) VALUES (1, 'admin', '!none', 'admin')")
    op.execute("SELECT setval(pg_get_serial_sequence('users', 'id'), 1)")

    for table, column, fk in USER_REFS:
        op.add_column(table, sa.Column(column, sa.Integer(), nullable=True))
        op.create_foreign_key(fk, table, "users", [column], ["id"], ondelete="SET NULL")

    op.drop_index("uq_saved_views_page_name", table_name="saved_views")
    op.add_column("saved_views", sa.Column("user_id", sa.Integer(), server_default="1", nullable=False))
    op.alter_column("saved_views", "user_id", server_default=None)
    op.create_foreign_key(
        "fk_saved_views_user_id_users", "saved_views", "users", ["user_id"], ["id"], ondelete="CASCADE"
    )
    op.create_index("uq_saved_views_user_page_name", "saved_views", ["user_id", "page", "name"], unique=True)

    op.create_table(
        "article_user_state",
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("article_id", sa.Integer(), nullable=False),
        sa.Column("is_read", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_bookmarked", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("bookmarked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["article_id"], ["articles.id"], name=op.f("fk_article_user_state_article_id_articles"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_article_user_state_user_id_users"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("user_id", "article_id", name=op.f("pk_article_user_state")),
    )
    op.execute(
        """
        INSERT INTO article_user_state (user_id, article_id, is_read, read_at, is_bookmarked, bookmarked_at)
        SELECT 1, article_id, is_read, read_at, is_bookmarked, bookmarked_at FROM article_state
        """
    )
    op.drop_table("article_state")
