"""/api/health (for container healthchecks), /api/system (status) and /api/system/updater (apply updates)."""

from __future__ import annotations

import logging
from typing import Literal

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse
from sqlalchemy import func, select, text

from app.api.deps import DbDep, SettingsDep
from app.models import CollectionRun
from app.models.base import utcnow
from app.services.attention import stale_run_hours
from app.services.status import system_status, worker_status
from app.services.updater import UpdaterUnavailable, updater_status
from app.services.updater import request as request_action

log = logging.getLogger(__name__)
router = APIRouter(tags=["system"])


@router.get("/api/health/live")
def live() -> dict[str, str]:
    """The process is up. Never touches the database."""
    return {"status": "ok"}


@router.get("/api/health/ready")
def ready(db: DbDep) -> JSONResponse:
    """The app can serve requests: the database answers. Reveals nothing else."""
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        log.exception("readiness check failed")
        return JSONResponse({"status": "unavailable"}, status_code=503)
    return JSONResponse({"status": "ok"})


@router.get("/api/health/collection")
def collection_health(db: DbDep, settings: SettingsDep) -> JSONResponse:
    """For an outside check (scripts/healthcheck.sh): is the worker alive, is the last success recent?

    Public like the other health endpoints. It reveals only operational state, no data. HTTP 503 when
    something needs attention, so a plain HTTP monitor works as well.
    """
    try:
        worker = worker_status(db, settings)
        last_ok = db.scalar(
            select(func.max(CollectionRun.finished_at)).where(CollectionRun.status.in_(("succeeded", "partial")))
        )
        # a first run that is still busy is not a problem yet
        any_run = db.scalar(select(CollectionRun.id).where(CollectionRun.finished_at.is_not(None)).limit(1)) is not None
    except Exception:
        log.exception("collection health check failed")
        return JSONResponse({"status": "unavailable", "problems": ["database not reachable"]}, status_code=503)
    limit = stale_run_hours(settings.collection_slots)
    hours = round((utcnow() - last_ok).total_seconds() / 3600, 1) if last_ok else None
    problems = []
    if not worker["online"]:
        problems.append("worker offline: no collection runs are executed")
    if any_run and (hours is None or hours > limit):
        problems.append(
            f"no successful collection run for {hours:.0f} hours" if hours is not None else "no successful run yet"
        )
    body = {
        "status": "problem" if problems else "ok",
        "problems": problems,
        "worker_online": worker["online"],
        "hours_since_success": hours,
        "stale_after_hours": limit,
    }
    return JSONResponse(body, status_code=503 if problems else 200)


@router.get("/api/system/status")
def status(db: DbDep, settings: SettingsDep) -> dict[str, object]:
    return system_status(db, settings)


# --- applying updates from the web interface (standalone VM, host-side updater) ------------------------
@router.get("/api/system/updater")
def updater(settings: SettingsDep) -> dict[str, object]:
    return updater_status(settings.updater_dir)


@router.post("/api/system/updater/{action}", status_code=202)
def updater_request(action: Literal["update", "check"], settings: SettingsDep) -> dict[str, object]:
    """Ask the host to look for new commits ("check") or to deploy them ("update"). The host picks the
    request up within seconds; the web app restarts during an update."""
    try:
        request_action(settings.updater_dir, action)
    except (UpdaterUnavailable, ValueError) as e:
        raise HTTPException(409, str(e)) from e
    return updater_status(settings.updater_dir)
