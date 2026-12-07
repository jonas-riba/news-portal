"""/api/health (public, for container healthchecks) and /api/system (authenticated)."""

from __future__ import annotations

import logging

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.api.deps import CurrentUser, DbDep, SettingsDep
from app.services.status import system_status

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


@router.get("/api/system/status")
def status(_: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, object]:
    return system_status(db, settings)
