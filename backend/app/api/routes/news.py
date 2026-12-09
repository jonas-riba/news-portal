"""/api/news — list with search & filters, facets, per-user read/bookmark state."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta
from typing import Literal
from zoneinfo import ZoneInfo

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import Select, and_, func, or_, select
from sqlalchemy.dialects.postgresql import insert

from app.api.deps import CurrentUser, DbDep, SettingsDep
from app.models import Article, ArticleUserState, Source
from app.models.base import utcnow
from app.news.categorize import CATEGORIES

router = APIRouter(prefix="/api/news", tags=["news"])

Importance = Literal["low", "normal", "high", "critical"]


class NewsFilter(BaseModel):
    q: str | None = Field(default=None, max_length=200)
    category: list[str] = []
    source: list[str] = []
    importance: list[Importance] = []
    date_from: date | None = None
    date_to: date | None = None
    status: Literal["all", "unread", "read"] = "all"
    bookmarked: bool = False
    min_relevance: int = Field(default=0, ge=0, le=100)


class ArticleOut(BaseModel):
    id: int
    title: str
    url: str
    source_key: str
    source_name: str
    published_at: datetime | None
    collected_at: datetime
    content_changed_at: datetime | None
    summary: str
    ai_summary: str | None = None
    categories: list[str]
    categorisation_confidence: float
    relevance_score: int
    importance: str
    also_seen_in: list[dict[str, str]]
    is_read: bool
    is_bookmarked: bool


class NewsPage(BaseModel):
    items: list[ArticleOut]
    total: int
    page: int
    page_size: int


def _filtered(f: NewsFilter, user_id: int, tz: str) -> Select:
    state = and_(ArticleUserState.article_id == Article.id, ArticleUserState.user_id == user_id)
    stmt = (
        select(Article, Source, ArticleUserState)
        .join(Source, Source.id == Article.source_id)
        .outerjoin(ArticleUserState, state)
    )
    if f.q:
        like = f"%{f.q.strip()}%"
        stmt = stmt.where(or_(Article.title.ilike(like), Article.summary.ilike(like), Article.content_text.ilike(like)))
    if f.category:
        stmt = stmt.where(Article.categories.overlap(f.category))
    if f.source:
        stmt = stmt.where(Source.key.in_(f.source))
    if f.importance:
        stmt = stmt.where(Article.importance.in_(f.importance))
    zone = ZoneInfo(tz)
    when = func.coalesce(Article.published_at, Article.collected_at)
    if f.date_from:
        stmt = stmt.where(when >= datetime.combine(f.date_from, time.min, zone))
    if f.date_to:
        stmt = stmt.where(when < datetime.combine(f.date_to + timedelta(days=1), time.min, zone))
    if f.status == "unread":
        stmt = stmt.where(or_(ArticleUserState.is_read.is_(None), ArticleUserState.is_read.is_(False)))
    elif f.status == "read":
        stmt = stmt.where(ArticleUserState.is_read.is_(True))
    if f.bookmarked:
        stmt = stmt.where(ArticleUserState.is_bookmarked.is_(True))
    if f.min_relevance:
        stmt = stmt.where(Article.relevance_score >= f.min_relevance)
    return stmt


def _out(a: Article, s: Source, st: ArticleUserState | None) -> ArticleOut:
    return ArticleOut(
        id=a.id,
        title=a.title,
        url=a.url,
        source_key=s.key,
        source_name=s.name,
        published_at=a.published_at,
        collected_at=a.collected_at,
        content_changed_at=a.content_changed_at,
        summary=a.summary,
        ai_summary=a.ai_summary or None,
        categories=a.categories,
        categorisation_confidence=a.categorisation_confidence,
        relevance_score=a.relevance_score,
        importance=a.importance,
        also_seen_in=a.also_seen_in or [],
        is_read=bool(st and st.is_read),
        is_bookmarked=bool(st and st.is_bookmarked),
    )


@router.get("", response_model=NewsPage)
def list_news(
    user: CurrentUser,
    db: DbDep,
    settings: SettingsDep,
    q: str | None = None,
    category: list[str] = Query(default=[]),
    source: list[str] = Query(default=[]),
    importance: list[Importance] = Query(default=[]),
    date_from: date | None = None,
    date_to: date | None = None,
    status_: Literal["all", "unread", "read"] = Query(default="all", alias="status"),
    bookmarked: bool = False,
    min_relevance: int = Query(default=0, ge=0, le=100),
    sort: Literal["newest", "relevance"] = "newest",
    page: int = Query(default=1, ge=1, le=10_000),
    page_size: int = Query(default=25, ge=1, le=100),
) -> NewsPage:
    f = NewsFilter(
        q=q,
        category=category,
        source=source,
        importance=importance,
        date_from=date_from,
        date_to=date_to,
        status=status_,
        bookmarked=bookmarked,
        min_relevance=min_relevance,
    )
    stmt = _filtered(f, user.id, settings.scheduler_timezone)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    newest = func.coalesce(Article.published_at, Article.collected_at).desc()
    order = (Article.relevance_score.desc(), newest) if sort == "relevance" else (newest, Article.id.desc())
    rows = db.execute(stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size)).all()
    return NewsPage(items=[_out(a, s, st) for a, s, st in rows], total=total, page=page, page_size=page_size)


@router.get("/facets")
def facets(_: CurrentUser, db: DbDep) -> dict[str, object]:
    cat_rows = db.execute(select(func.unnest(Article.categories).label("c"), func.count()).group_by("c")).all()
    counts = {c: n for c, n in cat_rows}
    sources = db.execute(
        select(Source.key, Source.name, func.count(Article.id))
        .outerjoin(Article, Article.source_id == Source.id)
        .where(Source.section == "news")
        .group_by(Source.key, Source.name)
        .order_by(Source.name)
    ).all()
    return {
        "categories": [{"key": k, "label": label, "count": counts.get(k, 0)} for k, label in CATEGORIES.items()],
        "sources": [{"key": k, "label": n, "count": c} for k, n, c in sources],
        "importance": ["critical", "high", "normal", "low"],
    }


class StateIn(BaseModel):
    is_read: bool | None = None
    is_bookmarked: bool | None = None


def _set_state(db: DbDep, user_id: int, article_ids: list[int], body: StateIn) -> None:
    if not article_ids or (body.is_read is None and body.is_bookmarked is None):
        return
    now = utcnow()
    values: dict[str, object] = {}
    if body.is_read is not None:
        values |= {"is_read": body.is_read, "read_at": now if body.is_read else None}
    if body.is_bookmarked is not None:
        values |= {"is_bookmarked": body.is_bookmarked, "bookmarked_at": now if body.is_bookmarked else None}
    rows = [{"user_id": user_id, "article_id": aid, **values} for aid in article_ids]
    stmt = insert(ArticleUserState).values(rows)
    db.execute(stmt.on_conflict_do_update(index_elements=["user_id", "article_id"], set_=values))
    db.commit()


@router.post("/{article_id}/state", response_model=ArticleOut)
def set_state(article_id: int, body: StateIn, user: CurrentUser, db: DbDep) -> ArticleOut:
    if db.get(Article, article_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Article not found")
    _set_state(db, user.id, [article_id], body)
    a, s, st = db.execute(
        select(Article, Source, ArticleUserState)
        .join(Source, Source.id == Article.source_id)
        .outerjoin(
            ArticleUserState, and_(ArticleUserState.article_id == Article.id, ArticleUserState.user_id == user.id)
        )
        .where(Article.id == article_id)
    ).one()
    return _out(a, s, st)


@router.post("/mark-read")
def mark_read(body: NewsFilter, user: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, int]:
    """Mark every article matching the filter as read."""
    ids = [a.id for a, _, _ in db.execute(_filtered(body, user.id, settings.scheduler_timezone)).all()]
    for i in range(0, len(ids), 1000):
        _set_state(db, user.id, ids[i : i + 1000], StateIn(is_read=True))
    return {"marked": len(ids)}
