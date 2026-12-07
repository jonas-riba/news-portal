"""Collection runs: queueing, claiming, executing steps with failure isolation, recovery.

The `collection_runs` table doubles as the work queue: the web app (manual trigger) and the daily job
insert `queued` rows; only the worker executes them. A PostgreSQL advisory lock (LOCK_COLLECTION_RUN)
guarantees that at most one run executes at any time, across all processes.
"""

from __future__ import annotations

import logging
import traceback
from collections.abc import Callable

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.collectors.base import CollectionResult
from app.collectors.http import Fetcher, FetchError
from app.collectors.learn_whatsnew import collect_learn_whatsnew
from app.collectors.rss import collect_rss
from app.db import LOCK_COLLECTION_RUN, get_lock_engine, new_session, try_advisory_lock
from app.models import CollectionRun, CollectionRunStep, Source
from app.models.base import utcnow
from app.news.ingest import ingest_items

log = logging.getLogger(__name__)

ACTIVE = ("queued", "running")
COLLECTORS: dict[str, Callable[[Fetcher, str, str | None, str | None], CollectionResult]] = {
    "rss": collect_rss,
    "learn_whatsnew": collect_learn_whatsnew,
}


class RunAlreadyActive(Exception):
    def __init__(self, run: CollectionRun) -> None:
        self.run = run


def enqueue_run(db: Session, trigger: str, user_id: int | None = None) -> CollectionRun:
    active = db.scalar(select(CollectionRun).where(CollectionRun.status.in_(ACTIVE)).order_by(CollectionRun.id))
    if active is not None:
        raise RunAlreadyActive(active)
    run = CollectionRun(trigger=trigger, status="queued", requested_by=user_id)
    db.add(run)
    db.commit()
    log.info("collection run queued", extra={"run_id": run.id, "trigger": trigger})
    return run


def recover_interrupted(db: Session) -> int:
    """Mark runs left `running` by a dead worker as interrupted. Call only while holding the run lock."""
    result = db.execute(
        update(CollectionRun)
        .where(CollectionRun.status == "running")
        .values(status="interrupted", finished_at=utcnow(), error_summary="Worker stopped during the run")
    )
    db.execute(
        update(CollectionRunStep)
        .where(CollectionRunStep.status == "running")
        .values(status="failed", finished_at=utcnow(), error="Interrupted")
    )
    db.commit()
    if result.rowcount:
        log.warning("marked interrupted collection runs", extra={"count": result.rowcount})
    return result.rowcount


def process_queue(fetcher_factory: Callable[[], Fetcher] = Fetcher) -> int:
    """Execute queued runs one by one. Returns the number of runs executed. Safe to call concurrently."""
    executed = 0
    with get_lock_engine().connect() as lock_conn:
        if not try_advisory_lock(lock_conn, LOCK_COLLECTION_RUN):
            return 0  # another process is collecting right now
        lock_conn.commit()
        with new_session() as db:
            recover_interrupted(db)
        while True:
            with new_session() as db:
                run = db.scalar(
                    select(CollectionRun)
                    .where(CollectionRun.status == "queued")
                    .order_by(CollectionRun.queued_at)
                    .limit(1)
                    .with_for_update(skip_locked=True)
                )
                if run is None:
                    break
                run.status = "running"
                run.started_at = run.heartbeat_at = utcnow()
                db.commit()
                run_id = run.id
            execute_run(run_id, fetcher_factory)
            executed += 1
    # closing lock_conn ends the session → lock released
    return executed


def _step(db: Session, run: CollectionRun, step: str, target: str | None) -> CollectionRunStep:
    s = CollectionRunStep(run_id=run.id, step=step, target=target, status="running", started_at=utcnow())
    db.add(s)
    run.heartbeat_at = utcnow()
    db.commit()
    return s


def collect_source(db: Session, fetcher: Fetcher, source: Source) -> dict[str, int]:
    collector = COLLECTORS.get(source.kind)
    if collector is None:
        raise FetchError(f"no collector for kind {source.kind!r}")
    result = collector(fetcher, source.url, source.etag, source.last_modified)
    now = utcnow()
    if result.not_modified:
        source.last_success_at = now
        source.last_error = None
        return {"seen": 0, "new": 0, "updated": 0, "duplicate": 0, "skipped": 0, "not_modified": 1}
    counts = ingest_items(db, source, result.items, now)
    source.etag = result.etag
    source.last_modified = result.last_modified
    source.last_success_at = now
    source.last_error = None
    source.last_item_count = len(result.items)
    return {**counts.__dict__, "not_modified": 0}


def execute_run(run_id: int, fetcher_factory: Callable[[], Fetcher] = Fetcher) -> None:
    with new_session() as db:
        run = db.get(CollectionRun, run_id)
        assert run is not None
        totals = {"sources": 0, "failed_sources": 0, "new": 0, "updated": 0, "duplicate": 0, "skipped": 0}
        log.info("collection run started", extra={"run_id": run_id, "trigger": run.trigger})
        try:
            with fetcher_factory() as fetcher:
                sources = db.scalars(select(Source).where(Source.enabled.is_(True)).order_by(Source.id)).all()
                for source in sources:  # failure isolation: one broken source never stops the others
                    step = _step(db, run, "news", source.key)
                    totals["sources"] += 1
                    try:
                        c = collect_source(db, fetcher, source)
                        step.status = "succeeded"
                        step.items_seen, step.items_new = c["seen"], c["new"]
                        step.items_updated, step.items_duplicate = c["updated"], c["duplicate"]
                        for k in ("new", "updated", "duplicate", "skipped"):
                            totals[k] += c[k]
                    except Exception as e:  # noqa: BLE001
                        db.rollback()
                        source = db.get(Source, source.id)
                        step = db.get(CollectionRunStep, step.id)
                        msg = str(e) if isinstance(e, FetchError) else f"{type(e).__name__}: {e}"
                        step.status, step.error = "failed", msg[:2000]
                        source.last_error, source.last_error_at = msg[:2000], utcnow()
                        totals["failed_sources"] += 1
                        log.warning("source failed", extra={"run_id": run_id, "source": source.key, "error": msg})
                    step.finished_at = utcnow()
                    db.commit()
            failed = totals["failed_sources"]
            run.status = "succeeded" if failed == 0 else ("failed" if failed == totals["sources"] else "partial")
            run.error_summary = f"{failed} of {totals['sources']} sources failed" if failed else None
        except Exception:  # noqa: BLE001 — unexpected crash: record it, never leave the run hanging
            db.rollback()
            run = db.get(CollectionRun, run_id)
            run.status = "failed"
            run.error_summary = traceback.format_exc(limit=5)[-2000:]
            log.exception("collection run crashed", extra={"run_id": run_id})
        run.stats = {"news": totals}
        run.finished_at = utcnow()
        db.commit()
        log.info("collection run finished", extra={"run_id": run_id, "status": run.status, **totals})
