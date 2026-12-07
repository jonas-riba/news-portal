"""Scheduled jobs (registered only in the scheduler-leader worker)."""

from __future__ import annotations

import logging

from apscheduler.schedulers.base import BaseScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from app.collection.runner import RunAlreadyActive, enqueue_run, process_queue
from app.config import Settings
from app.db import session_scope
from app.services.auth import prune_auth_tables

log = logging.getLogger(__name__)


def housekeeping() -> None:
    with session_scope() as db:
        prune_auth_tables(db)
    log.info("housekeeping finished")


def daily_collection() -> None:
    """06:00 Europe/Zurich: queue a scheduled run and execute it right away."""
    with session_scope() as db:
        try:
            enqueue_run(db, "scheduled")
        except RunAlreadyActive as e:
            log.info("scheduled run skipped: a run is already queued or running", extra={"run_id": e.run.id})
    process_queue()


def run_queue() -> None:
    process_queue()


def register_jobs(scheduler: BaseScheduler, settings: Settings) -> None:
    tz = settings.scheduler_timezone
    common = {"replace_existing": True, "max_instances": 1, "coalesce": True}
    scheduler.add_job(
        daily_collection,
        CronTrigger(hour=settings.collection_hour, minute=settings.collection_minute, timezone=tz),
        id="daily_collection",
        misfire_grace_time=3600,
        **common,
    )
    scheduler.add_job(run_queue, IntervalTrigger(seconds=settings.queue_poll_seconds), id="collection_queue", **common)
    scheduler.add_job(
        housekeeping,
        CronTrigger(hour=3, minute=30, timezone=tz),
        id="housekeeping",
        misfire_grace_time=6 * 3600,
        **common,
    )
