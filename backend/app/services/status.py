"""System status: database, schema revision and worker liveness."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import __version__
from app.config import Settings
from app.models import WorkerHeartbeat
from app.models.base import utcnow
from app.services.maintenance import backup_status, database_size


def schema_revision(db: Session) -> str | None:
    try:
        return db.execute(text("SELECT version_num FROM alembic_version")).scalar()
    except Exception:  # noqa: BLE001 — table missing before the first migration
        db.rollback()
        return None


def worker_status(db: Session, settings: Settings) -> dict[str, object]:
    stale_after = timedelta(seconds=settings.worker_heartbeat_seconds * 3)
    rows = db.scalars(select(WorkerHeartbeat).order_by(WorkerHeartbeat.last_seen_at.desc())).all()
    now = utcnow()
    workers = [
        {
            "worker_id": w.worker_id,
            "hostname": w.hostname,
            "version": w.version,
            "started_at": w.started_at,
            "last_seen_at": w.last_seen_at,
            "is_leader": w.is_leader,
            "online": now - w.last_seen_at <= stale_after,
        }
        for w in rows[:10]
    ]
    leader = next((w for w in workers if w["is_leader"] and w["online"]), None)
    last_seen: datetime | None = rows[0].last_seen_at if rows else None
    return {"online": leader is not None, "leader": leader, "last_seen_at": last_seen, "workers": workers}


def system_status(db: Session, settings: Settings) -> dict[str, object]:
    return {
        "version": __version__,
        "environment": settings.app_env,
        "server_time": utcnow(),
        "timezone": settings.scheduler_timezone,
        "database": {"ok": True, "schema_revision": schema_revision(db)},
        "worker": worker_status(db, settings),
        "backup": backup_status(db, settings),
        "database_size": database_size(db),
    }
