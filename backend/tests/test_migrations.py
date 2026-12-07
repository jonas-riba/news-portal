from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import text

from app.cli import alembic_config, ensure_admin, migrate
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
    ensure_admin()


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
