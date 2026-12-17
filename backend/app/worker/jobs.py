"""Scheduled jobs (registered only in the scheduler-leader worker)."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from apscheduler.schedulers.base import BaseScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from app.collection.runner import RunAlreadyActive, enqueue_run, process_queue
from app.config import Settings
from app.db import session_scope
from app.servicestatus.store import check_all

log = logging.getLogger(__name__)


class _QueuePollSkipFilter(logging.Filter):
    """Drop APScheduler's "skipped: maximum number of running instances" for the queue poller.

    While a run executes (minutes), the 5-second poller is skipped on every tick by design; logging a
    WARNING each time buried the real messages. Skips of the other jobs are still logged.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        return not ("maximum number of running instances" in msg and "run_queue" in msg)


_SKIP_FILTER = _QueuePollSkipFilter()


def daily_collection() -> None:
    """At each COLLECTION_TIMES slot: queue a scheduled run and execute it right away."""
    with session_scope() as db:
        try:
            enqueue_run(db, "scheduled")
        except RunAlreadyActive as e:
            log.info("scheduled run skipped: a run is already queued or running", extra={"run_id": e.run.id})
    process_queue()


def run_queue() -> None:
    process_queue()


def service_status(minutes: int) -> None:
    check_all(timedelta(minutes=minutes))


def register_jobs(scheduler: BaseScheduler, settings: Settings) -> None:
    tz = settings.scheduler_timezone
    sched_log = logging.getLogger("apscheduler.scheduler")
    if _SKIP_FILTER not in sched_log.filters:
        sched_log.addFilter(_SKIP_FILTER)
    common = {"replace_existing": True, "max_instances": 1, "coalesce": True}
    # One job per slot. If a run is still busy at the next slot, that slot is skipped (no overlap).
    for hour, minute in settings.collection_slots:
        scheduler.add_job(
            daily_collection,
            CronTrigger(hour=hour, minute=minute, timezone=tz),
            id=f"collection_{hour:02d}{minute:02d}",
            misfire_grace_time=1800,
            **common,
        )
    scheduler.add_job(run_queue, IntervalTrigger(seconds=settings.queue_poll_seconds), id="collection_queue", **common)
    if settings.service_status_enabled:
        minutes = settings.service_status_minutes
        scheduler.add_job(
            service_status,
            IntervalTrigger(minutes=minutes),
            args=[minutes],
            id="service_status",
            next_run_time=datetime.now(ZoneInfo(tz)),  # check right away after start-up, then every N minutes
            **common,
        )
