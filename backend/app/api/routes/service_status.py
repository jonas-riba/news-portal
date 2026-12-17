"""/api/service-status: state and portal-measured uptime of the monitored outside services."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, HTTPException

from app.api.deps import DbDep, SettingsDep
from app.servicestatus.store import check_all, overview

router = APIRouter(prefix="/api/service-status", tags=["service-status"])


@router.get("")
def get_status(db: DbDep, settings: SettingsDep) -> dict[str, object]:
    data = overview(db, settings.scheduler_timezone)
    data["enabled"] = settings.service_status_enabled
    data["interval_minutes"] = settings.service_status_minutes
    return data


@router.post("/check")
def check_now(settings: SettingsDep) -> dict[str, bool]:
    """Read all status pages now (takes a few seconds) instead of waiting for the next scheduled check."""
    if not settings.service_status_enabled:
        raise HTTPException(409, "The service status check is switched off (SERVICE_STATUS_ENABLED=false)")
    if not check_all(timedelta(minutes=settings.service_status_minutes)):
        raise HTTPException(409, "A check is already running — the page updates in a few seconds")
    return {"checked": True}
