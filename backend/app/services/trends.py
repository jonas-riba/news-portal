"""Trends: a daily snapshot of the key counts (stock values) plus weekly flows from timestamps.

Stock values (how many CVEs are open, overdue, …) cannot be reconstructed for the past, so they are
recorded after every collection run; the history starts with the first run after the update. Flows
(new relevant CVEs, decisions, cyberattacks per week) are derived from existing timestamps.
"""

from __future__ import annotations

from collections import Counter
from datetime import date, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import exists, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import (
    DeviceExposure,
    Incident,
    MetricSnapshot,
    TenantItem,
    Vulnerability,
    VulnerabilityMatch,
    VulnerabilityTriage,
)
from app.models.base import utcnow
from app.vulns.epss import HIGH_EPSS
from app.vulns.sla import due_date_expr, first_relevant_at, load_policy
from app.vulns.triage import HANDLED

DACH = ("CH", "DE", "AT")
METRICS = ("open", "critical_open", "exploited_open", "overdue", "high_epss", "in_progress", "handled")


def _relevant():
    return exists().where(
        VulnerabilityMatch.vulnerability_id == Vulnerability.id,
        VulnerabilityMatch.confidence.in_(("confirmed", "potential")),
    )


def _actionable():
    return ~exists().where(
        VulnerabilityTriage.vulnerability_id == Vulnerability.id, VulnerabilityTriage.status.in_(HANDLED)
    )


def current_values(db: Session, tz: str, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    today = now.astimezone(ZoneInfo(tz)).date()

    def count(*conds) -> int:
        return db.scalar(select(func.count()).select_from(Vulnerability).where(*conds)) or 0

    rel, act = _relevant(), _actionable()
    policy = load_policy(db)
    values: dict[str, Any] = {
        "open": count(rel, act),
        "critical_open": count(rel, act, Vulnerability.severity == "critical"),
        "exploited_open": count(rel, act, Vulnerability.exploited.is_(True)),
        "overdue": count(rel, act, due_date_expr(policy, tz) < today) if policy["enabled"] else None,
        "high_epss": count(rel, act, Vulnerability.epss_score >= HIGH_EPSS),
        "in_progress": db.scalar(
            select(func.count()).select_from(VulnerabilityTriage).where(VulnerabilityTriage.status == "in_progress")
        )
        or 0,
        "handled": db.scalar(
            select(func.count()).select_from(VulnerabilityTriage).where(VulnerabilityTriage.status.in_(HANDLED))
        )
        or 0,
    }
    if db.scalar(select(TenantItem.id).limit(1)) is not None:
        values["tenant_incidents"] = (
            db.scalar(
                select(func.count())
                .select_from(TenantItem)
                .where(TenantItem.kind == "issue", ~TenantItem.is_resolved, TenantItem.category == "incident")
            )
            or 0
        )
    exposed = db.scalar(select(func.count()).select_from(DeviceExposure)) or 0
    if exposed:
        values["exposed_cves"] = exposed
    return values


def take_snapshot(db: Session, tz: str, now: datetime | None = None) -> dict[str, Any]:
    """Upsert today's snapshot (the last run of a day wins)."""
    now = now or utcnow()
    day = now.astimezone(ZoneInfo(tz)).date()
    values = current_values(db, tz, now)
    stmt = insert(MetricSnapshot).values(day=day, values=values, taken_at=now)
    db.execute(stmt.on_conflict_do_update(index_elements=["day"], set_={"values": values, "taken_at": now}))
    db.flush()
    return {"seen": 1, "updated": 1, "day": day.isoformat()}


def week_start(d: date) -> date:
    return d - timedelta(days=d.weekday())


def trends(db: Session, tz: str, days: int, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    zone = ZoneInfo(tz)
    today = now.astimezone(zone).date()
    first_day = today - timedelta(days=days - 1)
    first_week = week_start(first_day)
    since = datetime.combine(first_week, datetime.min.time(), zone)

    snaps = db.scalars(select(MetricSnapshot).where(MetricSnapshot.day >= first_day).order_by(MetricSnapshot.day)).all()

    def local_week(ts: datetime | None) -> date | None:
        return week_start(ts.astimezone(zone).date()) if ts else None

    first_rel = first_relevant_at()
    new_rel = Counter(
        local_week(ts)
        for ts in db.scalars(select(first_rel).select_from(Vulnerability).where(_relevant(), first_rel >= since)).all()
    )
    decided = Counter(
        local_week(ts)
        for ts in db.scalars(
            select(VulnerabilityTriage.updated_at).where(
                VulnerabilityTriage.status.in_(HANDLED), VulnerabilityTriage.updated_at >= since
            )
        ).all()
    )
    attacks = db.execute(select(Incident.disclosed_at, Incident.country).where(Incident.disclosed_at >= since)).all()
    inc_all = Counter(local_week(ts) for ts, _ in attacks)
    inc_dach = Counter(local_week(ts) for ts, c in attacks if c in DACH)

    weeks = []
    w = first_week
    while w <= today:
        weeks.append(
            {
                "week": w.isoformat(),
                "partial": w + timedelta(days=6) > today,
                "new_relevant": new_rel.get(w, 0),
                "decided": decided.get(w, 0),
                "incidents": inc_all.get(w, 0),
                "incidents_dach": inc_dach.get(w, 0),
            }
        )
        w += timedelta(days=7)
    return {
        "days": days,
        "from": first_day.isoformat(),
        "to": today.isoformat(),
        "daily": [{"day": s.day.isoformat(), **s.values} for s in snaps],
        "weekly": weeks,
        "first_snapshot": (db.scalar(select(func.min(MetricSnapshot.day))) or None),
    }
