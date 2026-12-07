"""Scheduled jobs. Collection jobs are added in M7; M1 only ships housekeeping."""

from __future__ import annotations

import logging

from apscheduler.schedulers.base import BaseScheduler
from apscheduler.triggers.cron import CronTrigger

from app.db import session_scope
from app.services.auth import prune_auth_tables

log = logging.getLogger(__name__)


def housekeeping() -> None:
    with session_scope() as db:
        prune_auth_tables(db)
    log.info("housekeeping finished")


def register_jobs(scheduler: BaseScheduler, timezone: str) -> None:
    scheduler.add_job(
        housekeeping,
        CronTrigger(hour=3, minute=30, timezone=timezone),
        id="housekeeping",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
        misfire_grace_time=6 * 3600,
    )
