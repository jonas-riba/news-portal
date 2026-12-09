"""/api/notifications — digest settings (Teams / email), preview and test message."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from app.api.deps import CurrentUser, DbDep, SettingsDep
from app.notify import service

router = APIRouter(prefix="/api/notifications", tags=["notifications"])


class NotificationConfig(BaseModel):
    teams: bool = False
    email: bool = False
    email_to: list[str] = Field(default_factory=list, max_length=10)
    portal_url: str = Field(default="", max_length=500)
    news: bool = True
    vulnerabilities: bool = True
    tenant: bool = True
    incidents: Literal["dach", "all", "off"] = "dach"
    weekly: bool = False
    weekly_day: int = Field(default=0, ge=0, le=6)


def _state(db, settings) -> dict[str, Any]:
    cfg = service.load_config(db)
    return {
        "config": cfg,
        "available": service.available(settings),
        "active": service.active_channels(cfg, settings),
        "last": service.load_state(db).get("last"),
        "weekly_last": service.load_state(db).get("weekly_last"),
    }


@router.get("")
def get_notifications(_: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, Any]:
    return _state(db, settings)


@router.put("")
def put_notifications(body: NotificationConfig, user: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, Any]:
    try:
        service.save_config(db, body.model_dump(), user.id)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from e
    db.commit()
    return _state(db, settings)


@router.get("/preview")
def preview(_: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, Any]:
    d = service.preview(db, tz=settings.scheduler_timezone)
    return {**asdict(d), "headline": d.headline(), "empty": d.empty}


@router.post("/test")
def test(_: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, Any]:
    results = service.send_test(db, settings)
    if not results:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "No channel is enabled and configured — enable Teams or email first."
        )
    return {"results": results}


@router.post("/weekly")
def send_weekly_now(_: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, Any]:
    """Send the weekly summary now (does not change when the scheduled one goes out)."""
    results = service.send_weekly(db, settings)
    if not results:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "No channel is enabled and configured — enable Teams or email first."
        )
    return {"results": results}
