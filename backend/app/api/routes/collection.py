"""/api/collection — run history and manual triggering."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.api.deps import CurrentUser, DbDep
from app.collection.runner import RunAlreadyActive, enqueue_run
from app.models import CollectionRun

router = APIRouter(prefix="/api/collection", tags=["collection"])


class StepOut(BaseModel):
    id: int
    step: str
    target: str | None
    status: str
    started_at: datetime
    finished_at: datetime | None
    items_seen: int
    items_new: int
    items_updated: int
    items_duplicate: int
    error: str | None


class RunOut(BaseModel):
    id: int
    trigger: str
    status: str
    queued_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    stats: dict[str, Any]
    error_summary: str | None
    steps: list[StepOut] | None = None


def _out(r: CollectionRun, with_steps: bool) -> RunOut:
    return RunOut(
        id=r.id,
        trigger=r.trigger,
        status=r.status,
        queued_at=r.queued_at,
        started_at=r.started_at,
        finished_at=r.finished_at,
        stats=r.stats or {},
        error_summary=r.error_summary,
        steps=[StepOut.model_validate(s, from_attributes=True) for s in r.steps] if with_steps else None,
    )


@router.get("/runs", response_model=list[RunOut])
def list_runs(_: CurrentUser, db: DbDep, limit: int = Query(default=30, ge=1, le=200)) -> list[RunOut]:
    runs = db.scalars(select(CollectionRun).order_by(CollectionRun.id.desc()).limit(limit)).all()
    return [_out(r, False) for r in runs]


@router.get("/runs/{run_id}", response_model=RunOut)
def get_run(run_id: int, _: CurrentUser, db: DbDep) -> RunOut:
    run = db.scalar(select(CollectionRun).options(selectinload(CollectionRun.steps)).where(CollectionRun.id == run_id))
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Run not found")
    return _out(run, True)


@router.post("/runs", response_model=RunOut, status_code=status.HTTP_202_ACCEPTED)
def trigger_run(user: CurrentUser, db: DbDep) -> RunOut:
    """Queue a manual collection; the worker picks it up within its poll interval."""
    try:
        run = enqueue_run(db, "manual", user.id)
    except RunAlreadyActive as e:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Collection run #{e.run.id} is already {e.run.status}") from None
    return _out(run, False)
