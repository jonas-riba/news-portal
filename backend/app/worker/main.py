"""Worker process: leader election, scheduler lifecycle, heartbeat, graceful shutdown.

Exactly one worker process runs the scheduler: it must hold the PostgreSQL session-level
advisory lock LOCK_SCHEDULER_LEADER on a dedicated connection. Any other worker stays in
standby and takes over automatically when the lock becomes free (e.g. the old container
stopped, or its database connection died).
"""

from __future__ import annotations

import logging
import os
import signal
import socket
import threading
import uuid
from datetime import datetime

from alembic.script import ScriptDirectory
from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy import Connection, text
from sqlalchemy.dialects.postgresql import insert

from app import __version__
from app.cli import alembic_config, wait_for_db
from app.collection.runner import catch_up_if_missed
from app.config import Settings, get_settings
from app.db import (
    LOCK_SCHEDULER_LEADER,
    get_engine,
    get_lock_engine,
    holds_advisory_lock,
    session_scope,
    try_advisory_lock,
)
from app.logging_setup import configure_logging
from app.models import WorkerHeartbeat
from app.models.base import utcnow
from app.worker.jobs import register_jobs

log = logging.getLogger("app.worker")


class Worker:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.worker_id = f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.started_at: datetime = utcnow()
        self.stop = threading.Event()
        self.leader_conn: Connection | None = None
        self.scheduler: BackgroundScheduler | None = None

    # --- leadership -------------------------------------------------------
    @property
    def is_leader(self) -> bool:
        return self.leader_conn is not None

    def try_become_leader(self) -> None:
        conn = get_lock_engine().connect()
        try:
            got = try_advisory_lock(conn, LOCK_SCHEDULER_LEADER)
            conn.commit()
        except Exception:
            conn.close()
            raise
        if not got:
            conn.close()
            return
        self.leader_conn = conn
        self.scheduler = BackgroundScheduler(timezone=self.settings.scheduler_timezone)
        register_jobs(self.scheduler, self.settings)
        self.scheduler.start()
        jobs = [{"id": j.id, "next_run": str(j.next_run_time)} for j in self.scheduler.get_jobs()]
        log.info("became scheduler leader", extra={"worker_id": self.worker_id, "jobs": jobs})
        # The scheduler keeps jobs in memory: if the worker was down at the scheduled time, catch up once.
        with session_scope() as db:
            catch_up_if_missed(
                db, self.settings.collection_hour, self.settings.collection_minute, self.settings.scheduler_timezone
            )

    def leader_alive(self) -> bool:
        """The lock lives as long as its database session. Verify this session still owns it."""
        if self.leader_conn is None:
            return False
        try:
            held = holds_advisory_lock(self.leader_conn, LOCK_SCHEDULER_LEADER)
            self.leader_conn.commit()
        except Exception:  # noqa: BLE001
            log.exception("lost scheduler leadership (database connection failed)")
            return False
        if not held:
            log.error("lost scheduler leadership (database session was replaced)")
        return held

    def resign(self) -> None:
        if self.scheduler is not None:
            self.scheduler.shutdown(wait=True)  # lets a running job finish
            self.scheduler = None
        if self.leader_conn is not None:
            try:
                self.leader_conn.close()  # closing the session releases the advisory lock
            except Exception:  # noqa: BLE001
                log.debug("leader connection already broken")
            self.leader_conn = None

    # --- heartbeat --------------------------------------------------------
    def heartbeat(self) -> None:
        with session_scope() as db:
            now = utcnow()
            stmt = insert(WorkerHeartbeat).values(
                worker_id=self.worker_id,
                hostname=socket.gethostname(),
                version=__version__,
                started_at=self.started_at,
                last_seen_at=now,
                is_leader=self.is_leader,
            )
            db.execute(
                stmt.on_conflict_do_update(
                    index_elements=[WorkerHeartbeat.worker_id],
                    set_={"last_seen_at": now, "is_leader": self.is_leader},
                )
            )
            # Forget workers that have been gone for a day.
            db.execute(text("DELETE FROM worker_heartbeats WHERE last_seen_at < now() - interval '1 day'"))
        self.settings.worker_heartbeat_file.touch()

    # --- main loop --------------------------------------------------------
    def run(self) -> None:
        log.info("worker starting", extra={"worker_id": self.worker_id, "version": __version__})
        while not self.stop.is_set():
            try:
                if self.is_leader and not self.leader_alive():
                    self.resign()
                if not self.is_leader:
                    self.try_become_leader()
                    if not self.is_leader:
                        log.debug("standby: another worker holds the scheduler lock")
                self.heartbeat()
            except Exception:  # noqa: BLE001 — never let the loop die; retry next tick
                log.exception("worker loop error")
            self.stop.wait(self.settings.worker_heartbeat_seconds)
        log.info("worker stopping", extra={"worker_id": self.worker_id})
        self.resign()
        try:
            with session_scope() as db:
                db.execute(text("DELETE FROM worker_heartbeats WHERE worker_id = :w"), {"w": self.worker_id})
        except Exception:  # noqa: BLE001
            log.warning("could not remove heartbeat row on shutdown")
        self.settings.worker_heartbeat_file.unlink(missing_ok=True)
        log.info("worker stopped")


def wait_for_schema(stop: threading.Event) -> bool:
    """Do not run against an outdated schema: wait until the web container has migrated to head."""
    head = ScriptDirectory.from_config(alembic_config()).get_current_head()
    delay = 2.0
    while not stop.is_set():
        try:
            with get_engine().connect() as conn:
                current = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
            if current == head:
                return True
            log.info("waiting for database migrations", extra={"current": current, "head": head})
        except Exception as e:  # noqa: BLE001
            log.info("waiting for database schema", extra={"error": str(e).splitlines()[0]})
        stop.wait(delay)
        delay = min(delay * 2, 30)
    return False


def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level)
    worker = Worker(settings)

    def _stop(signum: int, _frame: object) -> None:
        log.info("shutdown signal received", extra={"signal": signal.Signals(signum).name})
        worker.stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    wait_for_db()
    if wait_for_schema(worker.stop):
        worker.run()


if __name__ == "__main__":
    main()
