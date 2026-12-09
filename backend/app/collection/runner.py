"""Collection runs: queueing, claiming, executing steps with failure isolation, recovery.

The `collection_runs` table doubles as the work queue: the web app (manual trigger) and the daily job
insert `queued` rows; only the worker executes them. A PostgreSQL advisory lock (LOCK_COLLECTION_RUN)
guarantees that at most one run executes at any time, across all processes.
"""

from __future__ import annotations

import logging
import traceback
from collections.abc import Callable
from datetime import datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.collectors.base import CollectionResult
from app.collectors.http import Fetcher, FetchError
from app.collectors.learn_whatsnew import collect_learn_whatsnew
from app.collectors.rss import collect_rss
from app.config import get_settings
from app.db import LOCK_COLLECTION_RUN, get_lock_engine, new_session, try_advisory_lock
from app.incidents.collect import collect_incident_source
from app.models import CollectionRun, CollectionRunStep, Source
from app.models.base import utcnow
from app.news.ingest import ingest_items
from app.notify.service import notify_after_run
from app.vulns.kev import collect_kev
from app.vulns.matching import rematch
from app.vulns.msrc import collect_msrc
from app.vulns.nvd import collect_nvd, enrich_kev
from app.vulns.store import UpsertCounts
from app.vulns.triage import reopen_on_escalation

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


def last_scheduled_time(now: datetime, hour: int, minute: int, tz: str) -> datetime:
    """The most recent scheduled time at or before `now` (DST-aware)."""
    zone = ZoneInfo(tz)
    local = now.astimezone(zone)
    candidate = datetime.combine(local.date(), time(hour, minute), zone)
    if candidate > local:
        candidate = datetime.combine(local.date() - timedelta(days=1), time(hour, minute), zone)
    return candidate


def catch_up_if_missed(
    db: Session, hour: int, minute: int, tz: str, now: datetime | None = None
) -> CollectionRun | None:
    """Queue one catch-up run when no run was queued since the last scheduled time (worker was down)."""
    now = now or utcnow()
    since = last_scheduled_time(now, hour, minute, tz)
    recent = db.scalar(select(CollectionRun.id).where(CollectionRun.queued_at >= since).limit(1))
    if recent is not None:
        return None
    try:
        run = enqueue_run(db, "catch-up")
    except RunAlreadyActive:
        return None
    log.warning("scheduled run was missed — catch-up run queued", extra={"run_id": run.id, "missed": since.isoformat()})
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


def process_queue(fetcher_factory: Callable[..., Fetcher] = Fetcher) -> int:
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


def _vuln_step(
    db: Session, run: CollectionRun, name: str, fn: Callable[[], Any], failures: list[str], stats: dict[str, Any]
) -> None:
    """Run one vulnerability workflow step with failure isolation and record its counts."""
    step = _step(db, run, name, None)
    try:
        result = fn()
        db.commit()
        step = db.get(CollectionRunStep, step.id)
        step.status = "succeeded"
        if isinstance(result, UpsertCounts):
            step.items_seen, step.items_new, step.items_updated = result.seen, result.new, result.updated
            stats[name] = {"seen": result.seen, "new": result.new, "updated": result.updated, "skipped": result.skipped}
        elif isinstance(result, dict):
            stats[name] = result
            step.items_new = int(result.get("confirmed", 0)) + int(result.get("potential", 0))
            step.items_seen = step.items_new + int(result.get("unconfirmed", 0))
    except Exception as e:  # noqa: BLE001
        db.rollback()
        step = db.get(CollectionRunStep, step.id)
        msg = str(e) if isinstance(e, FetchError) else f"{type(e).__name__}: {e}"
        step.status, step.error = "failed", msg[:2000]
        failures.append(name)
        log.warning("vulnerability step failed", extra={"run_id": run.id, "step": name, "error": msg})
    step.finished_at = utcnow()
    db.commit()


def execute_run(run_id: int, fetcher_factory: Callable[..., Fetcher] = Fetcher) -> None:
    settings = get_settings()
    with new_session() as db:
        run = db.get(CollectionRun, run_id)
        assert run is not None
        totals = {"sources": 0, "failed_sources": 0, "new": 0, "updated": 0, "duplicate": 0, "skipped": 0}
        vuln_stats: dict[str, Any] = {}
        vuln_failures: list[str] = []
        incident_totals = {"sources": 0, "failed_sources": 0, "new": 0, "updated": 0}
        log.info("collection run started", extra={"run_id": run_id, "trigger": run.trigger})
        try:
            # Steps 1–3: news (one step per source)
            with fetcher_factory() as fetcher:
                sources = db.scalars(
                    select(Source).where(Source.enabled.is_(True), Source.section == "news").order_by(Source.id)
                ).all()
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

                # Cyberattack overview: one isolated step per incident source
                incident_sources = db.scalars(
                    select(Source).where(Source.enabled.is_(True), Source.section == "incidents").order_by(Source.id)
                ).all()
                for source in incident_sources:
                    step = _step(db, run, "incidents", source.key)
                    incident_totals["sources"] += 1
                    try:
                        c = collect_incident_source(db, fetcher, source)
                        step.status = "succeeded"
                        step.items_seen, step.items_new, step.items_updated = c["seen"], c["new"], c["updated"]
                        incident_totals["new"] += c["new"]
                        incident_totals["updated"] += c["updated"]
                    except Exception as e:  # noqa: BLE001
                        db.rollback()
                        source = db.get(Source, source.id)
                        step = db.get(CollectionRunStep, step.id)
                        msg = str(e) if isinstance(e, FetchError) else f"{type(e).__name__}: {e}"
                        step.status, step.error = "failed", msg[:2000]
                        source.last_error, source.last_error_at = msg[:2000], utcnow()
                        incident_totals["failed_sources"] += 1
                        log.warning(
                            "incident source failed", extra={"run_id": run_id, "source": source.key, "error": msg}
                        )
                    step.finished_at = utcnow()
                    db.commit()

            # Steps 4–7: vulnerabilities, then matching against the inventory
            nvd_interval = 0.7 if settings.nvd_api_key else 6.5  # NVD: 50 vs 5 requests per 30 s
            api_key = settings.nvd_api_key.get_secret_value() if settings.nvd_api_key else None
            with (
                fetcher_factory(max_bytes=96 * 1024 * 1024, timeout=120.0) as big,
                fetcher_factory(min_interval=nvd_interval, timeout=90.0, max_attempts=5) as nvd_fetcher,
            ):
                skip = tuple(settings.msrc_skip_product_prefixes)
                _vuln_step(
                    db,
                    run,
                    "msrc",
                    lambda: collect_msrc(db, big, settings.msrc_months, skip),
                    vuln_failures,
                    vuln_stats,
                )
                _vuln_step(
                    db,
                    run,
                    "nvd",
                    lambda: collect_nvd(
                        db,
                        nvd_fetcher,
                        api_key=api_key,
                        initial_days=settings.nvd_initial_days,
                        max_age_days=settings.nvd_max_age_days,
                    ),
                    vuln_failures,
                    vuln_stats,
                )
                _vuln_step(db, run, "kev", lambda: collect_kev(db, big), vuln_failures, vuln_stats)
                _vuln_step(
                    db, run, "nvd-kev", lambda: enrich_kev(db, nvd_fetcher, api_key=api_key), vuln_failures, vuln_stats
                )
            _vuln_step(
                db,
                run,
                "matching",
                lambda: {**rematch(db), **reopen_on_escalation(db)},
                vuln_failures,
                vuln_stats,
            )

            failed_news = totals["failed_sources"]
            failed_incidents = incident_totals["failed_sources"]
            failures = failed_news + failed_incidents + len(vuln_failures)
            total_steps = totals["sources"] + incident_totals["sources"] + 5
            run.status = "succeeded" if failures == 0 else ("failed" if failures == total_steps else "partial")
            parts = []
            if failed_news:
                parts.append(f"{failed_news} of {totals['sources']} news sources failed")
            if failed_incidents:
                parts.append(f"{failed_incidents} of {incident_totals['sources']} cyberattack sources failed")
            if vuln_failures:
                parts.append(f"failed: {', '.join(vuln_failures)}")
            run.error_summary = "; ".join(parts) or None
        except Exception:  # noqa: BLE001 — unexpected crash: record it, never leave the run hanging
            db.rollback()
            run = db.get(CollectionRun, run_id)
            run.status = "failed"
            run.error_summary = traceback.format_exc(limit=5)[-2000:]
            log.exception("collection run crashed", extra={"run_id": run_id})
        run.stats = {"news": totals, "incidents": incident_totals, "vulnerabilities": vuln_stats}
        run.finished_at = utcnow()
        db.commit()
        # Step 11: digest to Teams / email (never fails the run)
        try:
            notify_after_run(db, settings, run)
            db.commit()
        except Exception:  # noqa: BLE001
            db.rollback()
            log.exception("notification step failed", extra={"run_id": run_id})
        log.info("collection run finished", extra={"run_id": run_id, "status": run.status, **totals})
