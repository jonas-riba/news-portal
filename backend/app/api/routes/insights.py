"""/api/trends, /api/reports/weekly and /api/saved-views."""

from __future__ import annotations

from datetime import date
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app.api.deps import CurrentUser, DbDep, SettingsDep
from app.models import Article, SavedView
from app.models.insights import SAVED_VIEW_PAGES
from app.news import ai_summary
from app.services.trends import MAX_SPAN_DAYS, trends
from app.services.weekly_report import build_report

router = APIRouter(tags=["insights"])
MAX_VIEWS = 30


@router.get("/api/trends")
def get_trends(
    _: CurrentUser,
    db: DbDep,
    settings: SettingsDep,
    days: int = Query(default=90, ge=1, le=MAX_SPAN_DAYS),
    date_from: date | None = Query(default=None, alias="from"),
    date_to: date | None = Query(default=None, alias="to"),
) -> dict[str, Any]:
    """The last `days` days, or any time frame `from`..`to` (inclusive, up to three years)."""
    try:
        return trends(db, settings.scheduler_timezone, days, start=date_from, end=date_to)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from e


def _report(db: DbDep, settings: SettingsDep, start: date | None, end: date | None) -> dict[str, Any]:
    try:
        return build_report(db, settings, end, start=start)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from e


@router.get("/api/reports/summary")
def summary_report(
    _: CurrentUser,
    db: DbDep,
    settings: SettingsDep,
    date_from: date | None = Query(default=None, alias="from"),
    date_to: date | None = Query(default=None, alias="to"),
) -> dict[str, Any]:
    """Management summary for `from`..`to` (default: the last seven days; at most one year)."""
    return _report(db, settings, date_from, date_to)


@router.get("/api/reports/weekly")
def weekly_report(_: CurrentUser, db: DbDep, settings: SettingsDep, end: date | None = None) -> dict[str, Any]:
    return _report(db, settings, None, end)


class SavedViewIn(BaseModel):
    page: Literal["news", "security", "cyberattacks", "tenant"]
    name: str = Field(min_length=1, max_length=80)
    query: str = Field(default="", max_length=2000)


def _out(v: SavedView) -> dict[str, Any]:
    return {"id": v.id, "page": v.page, "name": v.name, "query": v.query, "created_at": v.created_at}


def _clean_query(q: str) -> str:
    # A view stores the page's own filter query, never a full URL; drop paging and an open detail.
    q = q.strip().lstrip("?")
    if "://" in q or q.startswith("/"):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "query must be a URL query string")
    return "&".join(p for p in q.split("&") if p and not p.startswith(("page=", "cve=", "item=")))


@router.get("/api/saved-views")
def list_views(user: CurrentUser, db: DbDep, page: str | None = Query(default=None)) -> list[dict[str, Any]]:
    stmt = select(SavedView).where(SavedView.user_id == user.id)
    if page:
        if page not in SAVED_VIEW_PAGES:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "unknown page")
        stmt = stmt.where(SavedView.page == page)
    return [_out(v) for v in db.scalars(stmt.order_by(SavedView.name)).all()]


@router.post("/api/saved-views", status_code=status.HTTP_201_CREATED)
def save_view(body: SavedViewIn, user: CurrentUser, db: DbDep) -> dict[str, Any]:
    name = body.name.strip()
    if not name:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "name must not be empty")
    query = _clean_query(body.query)
    existing = db.scalar(
        select(SavedView).where(SavedView.user_id == user.id, SavedView.page == body.page, SavedView.name == name)
    )
    if existing is not None:  # same name: replace the filters
        existing.query = query
        db.commit()
        return _out(existing)
    count = db.scalar(select(func.count()).select_from(SavedView).where(SavedView.user_id == user.id)) or 0
    if count >= MAX_VIEWS:
        raise HTTPException(status.HTTP_409_CONFLICT, f"At most {MAX_VIEWS} saved views — delete one first.")
    v = SavedView(user_id=user.id, page=body.page, name=name, query=query)
    db.add(v)
    db.commit()
    return _out(v)


@router.delete("/api/saved-views/{view_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_view(view_id: int, user: CurrentUser, db: DbDep) -> None:
    v = db.get(SavedView, view_id)
    if v is None or v.user_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    db.delete(v)
    db.commit()


class AiSwitchIn(BaseModel):
    news_summaries: bool


def _ai_state(db, settings) -> dict[str, Any]:  # noqa: ANN001
    return {
        "configured": settings.anthropic_api_key is not None,
        "model": settings.ai_summary_model,
        "per_run": settings.ai_summaries_per_run,
        **ai_summary.load_switch(db),
        "summarised": db.scalar(select(func.count()).select_from(Article).where(Article.ai_summary.is_not(None))) or 0,
    }


@router.get("/api/ai")
def get_ai(_: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, Any]:
    return _ai_state(db, settings)


@router.put("/api/ai")
def put_ai(body: AiSwitchIn, user: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, Any]:
    ai_summary.save_switch(db, body.model_dump(), user.id)
    db.commit()
    return _ai_state(db, settings)
