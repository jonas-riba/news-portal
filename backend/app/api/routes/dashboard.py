"""/api/dashboard — summary widgets."""

from __future__ import annotations

from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo

from fastapi import APIRouter
from sqlalchemy import and_, exists, func, or_, select

from app.api.deps import CurrentUser, DbDep, SettingsDep
from app.api.routes.incidents import incident_summary
from app.api.routes.tenant import tenant_summary
from app.models import (
    Article,
    ArticleUserState,
    CollectionRun,
    Source,
    Vulnerability,
    VulnerabilityMatch,
    VulnerabilityTriage,
)
from app.models.base import utcnow
from app.services.attention import attention
from app.services.status import worker_status
from app.vulns.epss import HIGH_EPSS
from app.vulns.sla import due_date_expr, load_policy
from app.vulns.triage import HANDLED


def next_scheduled_run(now: datetime, hour: int, minute: int, tz: str) -> datetime:
    zone = ZoneInfo(tz)
    local = now.astimezone(zone)
    candidate = datetime.combine(local.date(), time(hour, minute), zone)
    if candidate <= local:
        candidate = datetime.combine(local.date() + timedelta(days=1), time(hour, minute), zone)
    return candidate


router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


def vulnerability_summary(db, today_start: datetime, now: datetime, tz: str = "UTC") -> dict[str, object]:
    """Counts only vulnerabilities matched to the inventory (confirmed or potential)."""

    def matched(*confidences: str):
        return exists().where(
            VulnerabilityMatch.vulnerability_id == Vulnerability.id, VulnerabilityMatch.confidence.in_(confidences)
        )

    def count(*conds) -> int:
        return db.scalar(select(func.count()).select_from(Vulnerability).where(*conds)) or 0

    relevant = matched("confirmed", "potential")
    # Decided CVEs (patched / not affected / risk accepted) no longer count as open risk.
    actionable = ~exists().where(
        VulnerabilityTriage.vulnerability_id == Vulnerability.id, VulnerabilityTriage.status.in_(HANDLED)
    )
    when = func.coalesce(Vulnerability.published_at, Vulnerability.first_seen_at)
    exploited_recent = and_(
        Vulnerability.exploited.is_(True),
        or_(when >= now - timedelta(days=365), Vulnerability.kev_date_added >= (now - timedelta(days=365)).date()),
    )
    policy = load_policy(db)
    due = due_date_expr(policy, tz)
    today = now.astimezone(ZoneInfo(tz)).date()
    latest = db.execute(
        select(
            Vulnerability.cve_id,
            Vulnerability.title,
            Vulnerability.severity,
            Vulnerability.cvss_score,
            Vulnerability.is_kev,
            Vulnerability.kev_due_date,
        )
        .where(relevant, exploited_recent, actionable)
        .order_by(func.coalesce(Vulnerability.kev_date_added, func.date(when)).desc())
        .limit(5)
    ).all()
    return {
        "new_today": count(relevant, Vulnerability.first_seen_at >= today_start),
        "new_7d": count(relevant, Vulnerability.first_seen_at >= now - timedelta(days=7)),
        "critical_30d": count(
            relevant, actionable, Vulnerability.severity == "critical", when >= now - timedelta(days=30)
        ),
        "exploited": count(relevant, exploited_recent, actionable),
        "exploited_unconfirmed": count(matched("unconfirmed"), ~relevant, exploited_recent, actionable),
        "overdue": count(relevant, actionable, due < today) if policy["enabled"] else None,
        "due_7d": count(relevant, actionable, due >= today, due <= today + timedelta(days=7))
        if policy["enabled"]
        else None,
        "high_epss": count(relevant, actionable, Vulnerability.epss_score >= HIGH_EPSS),
        "in_progress": db.scalar(
            select(func.count()).select_from(VulnerabilityTriage).where(VulnerabilityTriage.status == "in_progress")
        )
        or 0,
        "latest_exploited": [
            {
                "cve_id": r.cve_id,
                "title": r.title,
                "severity": r.severity,
                "cvss_score": r.cvss_score,
                "is_kev": r.is_kev,
                "kev_due_date": r.kev_due_date,
            }
            for r in latest
        ],
    }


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
        "vulnerabilities": vulnerability_summary(db, today_start, now, settings.scheduler_timezone),
        "incidents": incident_summary(db),
        "tenant": tenant_summary(db, now) if settings.microsoft_configured else None,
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


@router.get("/attention")
def get_attention(user: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, object]:
    """Today's prioritised to-do list and the navigation badges."""
    return attention(db, settings, user.id)
