"""Data retention (optional pruning of old news and cyberattack entries) and backup monitoring.

Retention (app_settings["retention"], edited on the Settings page, off by default):
  - news articles older than `articles_days` (by publication date) are deleted — bookmarked ones are kept;
  - cyberattack entries disclosed more than `incidents_days` ago are deleted;
  - news / cyberattack collection skips items older than the same limits, so pruned items are not
    collected again from feeds that still list them.
Always (housekeeping): collection-run history older than 400 days is deleted.
Vulnerabilities are never pruned — their history and triage decisions stay.

Backups: scripts/backup.sh records each verified dump in app_settings["backup.last"]
({"at", "file", "size"}). The portal shows its age and warns when it is older than
BACKUP_MAX_AGE_HOURS (default 26 h = a daily backup plus slack).
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, exists, func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import AppSetting, Article, ArticleUserState, CollectionRun, Incident
from app.models.base import utcnow

RETENTION_KEY = "retention"
BACKUP_KEY = "backup.last"
RUN_HISTORY_DAYS = 400
RETENTION_DEFAULTS: dict[str, Any] = {"enabled": False, "articles_days": 365, "incidents_days": 365}


def load_retention(db: Session) -> dict[str, Any]:
    row = db.get(AppSetting, RETENTION_KEY)
    return {**RETENTION_DEFAULTS, **(row.value if row and isinstance(row.value, dict) else {})}


def validate_retention(data: dict[str, Any]) -> dict[str, Any]:
    out = {**RETENTION_DEFAULTS, **{k: v for k, v in data.items() if k in RETENTION_DEFAULTS}}
    if not isinstance(out["enabled"], bool):
        raise ValueError("enabled must be true or false")
    for k in ("articles_days", "incidents_days"):
        v = out[k]
        if isinstance(v, bool) or not isinstance(v, int) or not 30 <= v <= 3650:
            raise ValueError(f"{k} must be a whole number of days between 30 and 3650")
    return out


def save_retention(db: Session, data: dict[str, Any], user_id: int | None) -> dict[str, Any]:
    policy = validate_retention(data)
    row = db.get(AppSetting, RETENTION_KEY)
    if row is None:
        db.add(AppSetting(key=RETENTION_KEY, value=policy, updated_by=user_id))
    else:
        row.value, row.updated_by = policy, user_id
    return policy


def retention_cutoff(db: Session, kind: str, now: datetime | None = None) -> datetime | None:
    """Oldest date still kept for 'articles' or 'incidents' (None = keep everything)."""
    policy = load_retention(db)
    if not policy["enabled"]:
        return None
    return (now or utcnow()) - timedelta(days=int(policy[f"{kind}_days"]))


def apply_retention(db: Session, now: datetime | None = None) -> dict[str, int]:
    now = now or utcnow()
    stats = {"articles": 0, "incidents": 0, "runs": 0}
    cutoff = retention_cutoff(db, "articles", now)
    if cutoff is not None:
        bookmarked = exists().where(ArticleUserState.article_id == Article.id, ArticleUserState.is_bookmarked.is_(True))
        stats["articles"] = (
            db.execute(
                delete(Article).where(func.coalesce(Article.published_at, Article.collected_at) < cutoff, ~bookmarked)
            ).rowcount
            or 0
        )
    cutoff = retention_cutoff(db, "incidents", now)
    if cutoff is not None:
        stats["incidents"] = db.execute(delete(Incident).where(Incident.disclosed_at < cutoff)).rowcount or 0
    stats["runs"] = (
        db.execute(
            delete(CollectionRun).where(
                CollectionRun.queued_at < now - timedelta(days=RUN_HISTORY_DAYS),
                CollectionRun.status.not_in(("queued", "running")),
            )
        ).rowcount
        or 0
    )
    return stats


def database_size(db: Session) -> int | None:
    try:
        return db.scalar(select(func.pg_database_size(func.current_database())))
    except Exception:  # noqa: BLE001 — informational only
        db.rollback()
        return None


def backup_status(db: Session, settings: Settings, now: datetime | None = None) -> dict[str, Any]:
    row = db.get(AppSetting, BACKUP_KEY)
    value = row.value if row and isinstance(row.value, dict) else None
    if not value or not value.get("at"):
        return {"recorded": False, "stale": None, "max_age_hours": settings.backup_max_age_hours}
    try:
        at = datetime.fromisoformat(str(value["at"]).replace("Z", "+00:00"))
    except ValueError:
        return {"recorded": False, "stale": None, "max_age_hours": settings.backup_max_age_hours}
    age_hours = ((now or utcnow()) - at).total_seconds() / 3600
    return {
        "recorded": True,
        "at": at,
        "file": str(value.get("file") or "")[:200],
        "size": value.get("size") if isinstance(value.get("size"), int) else None,
        "age_hours": round(age_hours, 1),
        "stale": age_hours > settings.backup_max_age_hours,
        "max_age_hours": settings.backup_max_age_hours,
    }


def backup_problem(db: Session, settings: Settings) -> str | None:
    """A warning for the digest — only once backups were set up (never nag a fresh install)."""
    b = backup_status(db, settings)
    if b["recorded"] and b["stale"]:
        days = b["age_hours"] / 24
        age = f"{days:.1f} days" if days >= 1.5 else f"{b['age_hours']:.0f} hours"
        return f"The last database backup is {age} old — check the backup cron job (scripts/backup.sh)."
    return None
