"""Database engine, sessions and PostgreSQL advisory-lock helpers."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache

from sqlalchemy import Connection, Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from app.config import get_settings

# Advisory lock ids (64-bit). Keep them unique and documented.
LOCK_MIGRATIONS = 7_301_001
LOCK_SCHEDULER_LEADER = 7_301_002
LOCK_COLLECTION_RUN = 7_301_003
LOCK_SERVICE_STATUS = 7_301_004


@lru_cache
def get_engine() -> Engine:
    s = get_settings()
    return create_engine(
        s.sqlalchemy_url,
        pool_pre_ping=True,
        pool_size=s.db_pool_size,
        max_overflow=s.db_pool_size,
        pool_recycle=1800,
    )


@lru_cache
def get_lock_engine() -> Engine:
    """Unpooled engine for connections that hold session-level advisory locks.

    With a pool, close() only returns the connection to the pool and the PostgreSQL session —
    and its locks — would survive. Without a pool, close() really ends the session.
    """
    return create_engine(get_settings().sqlalchemy_url, poolclass=NullPool)


@lru_cache
def _session_factory() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


def new_session() -> Session:
    return _session_factory()()


@contextmanager
def session_scope() -> Iterator[Session]:
    """Transactional scope: commit on success, roll back on error."""
    session = new_session()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def try_advisory_lock(conn: Connection, lock_id: int) -> bool:
    return bool(conn.execute(text("SELECT pg_try_advisory_lock(:id)"), {"id": lock_id}).scalar())


def advisory_lock(conn: Connection, lock_id: int) -> None:
    conn.execute(text("SELECT pg_advisory_lock(:id)"), {"id": lock_id})


def holds_advisory_lock(conn: Connection, lock_id: int) -> bool:
    """True if *this* database session currently holds the lock.

    A plain ping is not enough: SQLAlchemy transparently reconnects a broken connection, and the
    new session does not own the lock. Lock ids < 2**32 map to classid 0 / objid = id.
    """
    return bool(
        conn.execute(
            text(
                "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND classid = 0 "
                "AND objid = :id AND objsubid = 1 AND granted AND pid = pg_backend_pid())"
            ),
            {"id": lock_id},
        ).scalar()
    )


def advisory_unlock(conn: Connection, lock_id: int) -> None:
    conn.execute(text("SELECT pg_advisory_unlock(:id)"), {"id": lock_id})
