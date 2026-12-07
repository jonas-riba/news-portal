"""/api/dashboard — summary widgets."""

from __future__ import annotations

from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo

from fastapi import APIRouter
from sqlalchemy import and_, func, or_, select

from app.api.deps import CurrentUser, DbDep, SettingsDep
from app.models import Article, ArticleUserState, CollectionRun, Source
from app.models.base import utcnow
from app.services.status import worker_status


def next_scheduled_run(now: datetime, hour: int, minute: int, tz: str) -> datetime:
    zone = ZoneInfo(tz)
    local = now.astimezone(zone)
    candidate = datetime.combine(local.date(), time(hour, minute), zone)
    if candidate <= local:
        candidate = datetime.combine(local.date() + timedelta(days=1), time(hour, minute), zone)
    return candidate


router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("")
def dashboard(user: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, object]:
    now = utcnow()
    zone = ZoneInfo(settings.scheduler_timezone)
    today_start = datetime.combine(now.astimezone(zone).date(), time.min, zone)
    unread_cond = or_(ArticleUserState.is_read.is_(None), ArticleUserState.is_read.is_(False))
    state_join = and_(ArticleUserState.article_id == Article.id, ArticleUserState.user_id == user.id)

    # "New today": first collected today and published recently — the initial backfill of a new
    # source does not count as news.
    new_today = db.scalar(
        select(func.count())
        .select_from(Article)
        .where(
            Article.collected_at >= today_start,
            or_(Article.published_at.is_(None), Article.published_at >= now - timedelta(days=7)),
        )
    )
    unread = db.scalar(
        select(func.count()).select_from(Article).outerjoin(ArticleUserState, state_join).where(unread_cond)
    )
    important_unread = db.scalar(
        select(func.count())
        .select_from(Article)
        .outerjoin(ArticleUserState, state_join)
        .where(unread_cond, Article.importance.in_(("critical", "high")))
    )
    latest_important = db.execute(
        select(Article, Source)
        .join(Source, Source.id == Article.source_id)
        .outerjoin(ArticleUserState, state_join)
        .where(unread_cond, Article.importance.in_(("critical", "high")))
        .order_by(func.coalesce(Article.published_at, Article.collected_at).desc())
        .limit(6)
    ).all()
    last_success = db.scalar(
        select(CollectionRun)
        .where(CollectionRun.status.in_(("succeeded", "partial")))
        .order_by(CollectionRun.finished_at.desc())
        .limit(1)
    )
    last_run = db.scalar(select(CollectionRun).order_by(CollectionRun.id.desc()).limit(1))
    failing_sources = db.scalar(
        select(func.count())
        .select_from(Source)
        .where(
            Source.enabled.is_(True),
            Source.last_error.is_not(None),
        )
    )

    def run_brief(r: CollectionRun | None) -> dict[str, object] | None:
        if r is None:
            return None
        return {
            "id": r.id,
            "trigger": r.trigger,
            "status": r.status,
            "queued_at": r.queued_at,
            "started_at": r.started_at,
            "finished_at": r.finished_at,
            "stats": r.stats or {},
            "error_summary": r.error_summary,
        }

    return {
        "news": {"new_today": new_today, "unread": unread, "important_unread": important_unread},
        # Vulnerability intelligence arrives in milestone M5 — reported as not available, never as 0.
        "vulnerabilities": None,
        "latest_important": [
            {
                "id": a.id,
                "title": a.title,
                "url": a.url,
                "source_name": s.name,
                "importance": a.importance,
                "published_at": a.published_at,
                "categories": a.categories,
            }
            for a, s in latest_important
        ],
        "collection": {
            "last_success": run_brief(last_success),
            "last_run": run_brief(last_run),
            "failing_sources": failing_sources,
            "next_scheduled_at": next_scheduled_run(
                now, settings.collection_hour, settings.collection_minute, settings.scheduler_timezone
            ),
            "schedule": f"daily {settings.collection_hour:02d}:{settings.collection_minute:02d} "
            f"{settings.scheduler_timezone}",
            "worker": worker_status(db, settings),
        },
    }
