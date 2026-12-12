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


def month_start(d: date) -> date:
    return d.replace(day=1)


MAX_SPAN_DAYS = 3 * 366  # three years
WEEKLY_UP_TO_DAYS = 184  # longer time frames are grouped by month so the bars stay readable


def trends(
    db: Session,
    tz: str,
    days: int | None = None,
    now: datetime | None = None,
    start: date | None = None,
    end: date | None = None,
) -> dict[str, Any]:
    """Daily snapshots and per-period flows for `start`..`end` (inclusive local dates).

    Give either `days` (the last N days up to `end`) or `start`; `end` defaults to today and is never
    later than today. Periods are calendar weeks (from Monday) or, for long time frames, calendar months;
    only events inside the time frame are counted, so a cut first / last period is marked `partial`.
    """
    now = now or utcnow()
    zone = ZoneInfo(tz)
    today = now.astimezone(zone).date()
    end = min(end or today, today)
    if start is None:
        start = end - timedelta(days=(days or 90) - 1)
    if start > end:
        raise ValueError("The start date must not be after the end date.")
    span = (end - start).days + 1
    if span > MAX_SPAN_DAYS:
        raise ValueError(f"The time frame may span at most {MAX_SPAN_DAYS} days.")
    bucket = "week" if span <= WEEKLY_UP_TO_DAYS else "month"
    bucket_of = week_start if bucket == "week" else month_start

    def next_bucket(d: date) -> date:
        if bucket == "week":
            return d + timedelta(days=7)
        return (d.replace(day=28) + timedelta(days=4)).replace(day=1)

    since = datetime.combine(start, datetime.min.time(), zone)
    until = datetime.combine(end + timedelta(days=1), datetime.min.time(), zone)

    snaps = db.scalars(
        select(MetricSnapshot)
        .where(MetricSnapshot.day >= start, MetricSnapshot.day <= end)
        .order_by(MetricSnapshot.day)
    ).all()

    def local_bucket(ts: datetime | None) -> date | None:
        return bucket_of(ts.astimezone(zone).date()) if ts else None

    first_rel = first_relevant_at()
    new_rel = Counter(
        local_bucket(ts)
        for ts in db.scalars(
            select(first_rel).select_from(Vulnerability).where(_relevant(), first_rel >= since, first_rel < until)
        ).all()
    )
    decided = Counter(
        local_bucket(ts)
        for ts in db.scalars(
            select(VulnerabilityTriage.updated_at).where(
                VulnerabilityTriage.status.in_(HANDLED),
                VulnerabilityTriage.updated_at >= since,
                VulnerabilityTriage.updated_at < until,
            )
        ).all()
    )
    attacks = db.execute(
        select(Incident.disclosed_at, Incident.country).where(
            Incident.disclosed_at >= since, Incident.disclosed_at < until, Incident.duplicate_of_id.is_(None)
        )
    ).all()
    inc_all = Counter(local_bucket(ts) for ts, _ in attacks)
    inc_dach = Counter(local_bucket(ts) for ts, c in attacks if c in DACH)

    periods = []
    b = bucket_of(start)
    while b <= end:
        nb = next_bucket(b)
        periods.append(
            {
                "period": b.isoformat(),
                "partial": b < start or nb - timedelta(days=1) > end,
                "new_relevant": new_rel.get(b, 0),
                "decided": decided.get(b, 0),
                "incidents": inc_all.get(b, 0),
                "incidents_dach": inc_dach.get(b, 0),
            }
        )
        b = nb
    return {
        "days": span,
        "from": start.isoformat(),
        "to": end.isoformat(),
        "bucket": bucket,
        "daily": [{"day": s.day.isoformat(), **s.values} for s in snaps],
        "periods": periods,
        "first_snapshot": (db.scalar(select(func.min(MetricSnapshot.day))) or None),
    }
