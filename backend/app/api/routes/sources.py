"""/api/sources — the news source registry."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.api.deps import CurrentUser, DbDep
from app.models import Article, Source
from app.news.source_health import newest_items, source_health
from app.news.sources import validate_source

router = APIRouter(prefix="/api/sources", tags=["sources"])


class SourceOut(BaseModel):
    id: int
    key: str
    name: str
    kind: str
    section: str
    url: str
    enabled: bool
    default_categories: list[str]
    fetch_config: dict[str, Any]
    last_success_at: datetime | None
    last_error: str | None
    last_error_at: datetime | None
    last_item_count: int | None
    article_count: int
    seeded: bool
    # ok / failing / broken / quiet / pending / disabled, see app/news/source_health.py
    health: dict[str, Any] = {}


class SourceIn(BaseModel):
    key: str = Field(min_length=2, max_length=63)
    name: str = Field(min_length=1, max_length=200)
    kind: str
    section: str = "news"
    url: str = Field(max_length=1000)
    enabled: bool = True
    default_categories: list[str] = []
    fetch_config: dict[str, Any] = {}


class SourcePatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    url: str | None = Field(default=None, max_length=1000)
    enabled: bool | None = None
    default_categories: list[str] | None = None
    fetch_config: dict[str, Any] | None = None


def _out(s: Source, count: int, newest: datetime | None = None) -> SourceOut:
    return SourceOut(
        id=s.id,
        key=s.key,
        name=s.name,
        kind=s.kind,
        section=s.section,
        url=s.url,
        enabled=s.enabled,
        default_categories=list(s.default_categories or []),
        fetch_config=dict(s.fetch_config or {}),
        last_success_at=s.last_success_at,
        last_error=s.last_error,
        last_error_at=s.last_error_at,
        last_item_count=s.last_item_count,
        article_count=count,
        seeded=s.seeded,
        health=source_health(s, newest),
    )


def _count(db: DbDep, source_id: int) -> int:
    return db.scalar(select(func.count()).select_from(Article).where(Article.source_id == source_id)) or 0


@router.get("", response_model=list[SourceOut])
def list_sources(_: CurrentUser, db: DbDep) -> list[SourceOut]:
    counts = dict(db.execute(select(Article.source_id, func.count()).group_by(Article.source_id)).all())
    newest = newest_items(db)
    return [
        _out(s, counts.get(s.id, 0), newest.get(s.id)) for s in db.scalars(select(Source).order_by(Source.name)).all()
    ]


@router.post("", response_model=SourceOut, status_code=status.HTTP_201_CREATED)
def create_source(body: SourceIn, _: CurrentUser, db: DbDep) -> SourceOut:
    try:
        validate_source(body.key, body.kind, body.url, body.default_categories, body.fetch_config, body.section)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    s = Source(**body.model_dump())
    db.add(s)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, f"A source with key {body.key!r} already exists") from None
    return _out(s, 0)


@router.patch("/{source_id}", response_model=SourceOut)
def update_source(source_id: int, body: SourcePatch, _: CurrentUser, db: DbDep) -> SourceOut:
    s = db.get(Source, source_id)
    if s is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Source not found")
    data = body.model_dump(exclude_unset=True)
    merged = {
        "url": data.get("url", s.url),
        "default_categories": data.get("default_categories", list(s.default_categories or [])),
        "fetch_config": data.get("fetch_config", dict(s.fetch_config or {})),
    }
    try:
        validate_source(s.key, s.kind, merged["url"], merged["default_categories"], merged["fetch_config"], s.section)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    if "url" in data and data["url"] != s.url:
        s.etag = s.last_modified = None  # different resource: drop conditional-GET state
    for k, v in data.items():
        setattr(s, k, v)
    db.commit()
    return _out(s, _count(db, s.id), newest_items(db).get(s.id))


@router.delete("/{source_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_source(source_id: int, _: CurrentUser, db: DbDep) -> Response:
    """Deletes the source and its articles. Seeded sources are not re-created later."""
    s = db.get(Source, source_id)
    if s is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Source not found")
    db.delete(s)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
