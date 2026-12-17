from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import text

from app.cli import alembic_config, migrate
from app.db import LOCK_MIGRATIONS, advisory_lock, advisory_unlock, get_engine
from app.models import Base


def _current(conn) -> str | None:
    return conn.execute(text("SELECT version_num FROM alembic_version")).scalar()


def test_schema_is_at_head():
    head = ScriptDirectory.from_config(alembic_config()).get_current_head()
    with get_engine().connect() as conn:
        assert _current(conn) == head


def test_models_match_migrations():
    """Fails when a model changed without a migration."""
    with get_engine().connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
    assert diff == []


def test_downgrade_and_upgrade_roundtrip():
    cfg = alembic_config()
    with get_engine().connect() as conn:
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "base")
        conn.commit()
        assert conn.execute(text("SELECT to_regclass('users')")).scalar() is None
        command.upgrade(cfg, "head")
        conn.commit()


def test_removing_accounts_merges_read_state_and_keeps_saved_views(db):
    """Upgrade from the last version with user accounts: two users' state becomes one shared state."""
    from .test_api_news import _seed_articles

    _seed_articles(db)
    a1, a2 = sorted(db.scalars(text("SELECT id FROM articles")).all())[:2]
    db.close()
    cfg = alembic_config()
    with get_engine().connect() as conn:
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "7b3e9d1f4a62")
        conn.commit()
        # the downgrade recreated the accounts with "admin" (id 1); add a second user
        conn.execute(
            text(
                "INSERT INTO users (id, username, password_hash) VALUES (2, 'anna', 'x');"
                "INSERT INTO saved_views (user_id, page, name, query) VALUES "
                "(1, 'news', 'Mine', 'q=1'), (2, 'news', 'Mine', 'q=2'), (2, 'security', 'KEV', 'kev=true');"
                "INSERT INTO app_settings (key, value, updated_by) VALUES ('x', '{}', 2);"
            )
        )
        conn.execute(
            text(
                "INSERT INTO article_user_state (user_id, article_id, is_read, is_bookmarked) VALUES "
                "(1, :a1, true, false), (2, :a1, false, true), (2, :a2, false, false)"
            ),
            {"a1": a1, "a2": a2},
        )
        conn.commit()
        command.upgrade(cfg, "head")
        conn.commit()
        state = conn.execute(text("SELECT article_id, is_read, is_bookmarked FROM article_state ORDER BY 1")).all()
        assert [tuple(r) for r in state] == [(a1, True, True), (a2, False, False)]
        views = conn.execute(text("SELECT page, name, query FROM saved_views ORDER BY page")).all()
        assert [tuple(r) for r in views] == [("news", "Mine", "q=1"), ("security", "KEV", "kev=true")]
        assert conn.execute(text("SELECT to_regclass('users')")).scalar() is None


def test_migrate_is_idempotent():
    migrate()
    migrate()


def test_migrate_waits_for_lock_holder():
    """A second migrate() blocks while another process holds the migration lock."""
    import threading

    done = threading.Event()
    with get_engine().connect() as holder:
        advisory_lock(holder, LOCK_MIGRATIONS)
        holder.commit()
        t = threading.Thread(target=lambda: (migrate(), done.set()))
        t.start()
        assert not done.wait(1.5), "migrate() must wait for the lock"
        advisory_unlock(holder, LOCK_MIGRATIONS)
        holder.commit()
    t.join(30)
    assert done.is_set()
