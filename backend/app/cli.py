"""Operational commands.

python -m app.cli prestart          migrate (advisory-locked) + create the first admin if needed
python -m app.cli migrate           alembic upgrade head under an advisory lock
python -m app.cli reset-password    set a user's password (reads it from stdin or a prompt)
python -m app.cli worker-healthy    exit 0 if the worker heartbeat file is fresh
"""

from __future__ import annotations

import argparse
import getpass
import logging
import sys
import time
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import text

from app.config import get_settings
from app.db import LOCK_MIGRATIONS, advisory_lock, advisory_unlock, get_engine, get_lock_engine, session_scope
from app.logging_setup import configure_logging

log = logging.getLogger("app.cli")
BACKEND_DIR = Path(__file__).resolve().parent.parent


def alembic_config() -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    return cfg


def wait_for_db(timeout: float = 90) -> None:
    deadline = time.monotonic() + timeout
    delay = 1.0
    while True:
        try:
            with get_engine().connect() as conn:
                conn.execute(text("SELECT 1"))
            return
        except Exception as e:  # noqa: BLE001
            if time.monotonic() > deadline:
                raise SystemExit(f"database not reachable after {timeout:.0f}s: {e}") from e
            log.info("waiting for database", extra={"error": str(e).splitlines()[0]})
            time.sleep(delay)
            delay = min(delay * 2, 10)


def migrate() -> None:
    """Upgrade to head. The advisory lock makes concurrent invocations wait instead of racing."""
    wait_for_db()
    cfg = alembic_config()
    with get_lock_engine().connect() as conn:
        advisory_lock(conn, LOCK_MIGRATIONS)
        conn.commit()
        try:
            cfg.attributes["connection"] = conn
            before = conn.execute(text("SELECT to_regclass('alembic_version') IS NOT NULL")).scalar()
            rev_before = conn.execute(text("SELECT version_num FROM alembic_version")).scalar() if before else None
            conn.commit()
            command.upgrade(cfg, "head")
            conn.commit()
            rev_after = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
            log.info(
                "migrations applied" if rev_after != rev_before else "schema up to date",
                extra={"from_revision": rev_before, "to_revision": rev_after},
            )
        finally:
            advisory_unlock(conn, LOCK_MIGRATIONS)
            conn.commit()


def ensure_admin() -> None:
    from app.services.auth import ensure_admin as _ensure

    with session_scope() as db:
        _ensure(db, get_settings())


def seed() -> None:
    from app.news.sources import seed_sources
    from app.vulns.products import seed_products

    with session_scope() as db:
        seed_sources(db)
        seed_products(db)


def collect_now() -> None:
    """Queue a manual run and execute it in this process (useful for testing a deployment)."""
    from app.collection.runner import RunAlreadyActive, enqueue_run, process_queue

    with session_scope() as db:
        try:
            enqueue_run(db, "manual")
        except RunAlreadyActive as e:
            log.info("a run is already queued or running", extra={"run_id": e.run.id})
    process_queue()


def reset_password(username: str) -> None:
    from app.services.auth import set_password

    if sys.stdin.isatty():
        pw = getpass.getpass("New password: ")
        if pw != getpass.getpass("Repeat: "):
            raise SystemExit("Passwords do not match")
    else:
        pw = sys.stdin.readline().rstrip("\n")
    with session_scope() as db:
        set_password(db, username, pw)
    log.info("password reset; all sessions of the user were revoked", extra={"username": username})


def worker_healthy() -> int:
    s = get_settings()
    try:
        age = time.time() - s.worker_heartbeat_file.stat().st_mtime
    except FileNotFoundError:
        return 1
    return 0 if age <= s.worker_heartbeat_seconds * 3 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="app.cli")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("prestart")
    sub.add_parser("migrate")
    rp = sub.add_parser("reset-password")
    rp.add_argument("username")
    sub.add_parser("worker-healthy")
    sub.add_parser("collect")
    args = parser.parse_args(argv)

    if args.cmd == "worker-healthy":  # runs every few seconds: no logging setup, no DB
        return worker_healthy()

    configure_logging(get_settings().log_level)
    if args.cmd == "prestart":
        migrate()
        seed()
        ensure_admin()
    elif args.cmd == "collect":
        collect_now()
    elif args.cmd == "migrate":
        migrate()
    elif args.cmd == "reset-password":
        reset_password(args.username)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
