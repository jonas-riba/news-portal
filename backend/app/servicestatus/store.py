"""Record service states as periods and compute the portal-measured uptime.

Uptime = share of the *checked* time in which the component had no partial or major outage. Degraded
performance and maintenance count as up (they are shown separately in the daily bars); time in which
the portal could not check (worker down, status page unreachable) is "unknown" and left out.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from app.collectors.http import Fetcher
from app.db import LOCK_SERVICE_STATUS, get_lock_engine, session_scope, try_advisory_lock
from app.models import ServiceComponent, ServiceProvider, ServiceStatusPeriod
from app.models.base import utcnow
from app.servicestatus.sources import PROVIDERS, Provider, Reading

log = logging.getLogger(__name__)

DOWN = {"partial_outage", "major_outage"}
RANK = {"operational": 0, "maintenance": 1, "degraded": 2, "partial_outage": 3, "major_outage": 4}
UPTIME_WINDOWS = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
    "90d": timedelta(days=90),
}
DAY_BARS = 90
KEEP_DAYS = 400


# --- recording ------------------------------------------------------------------------------------------
def _open_period(db: Session, comp: ServiceComponent) -> ServiceStatusPeriod | None:
    return db.scalar(
        select(ServiceStatusPeriod)
        .where(ServiceStatusPeriod.component_id == comp.id, ServiceStatusPeriod.ended_at.is_(None))
        .order_by(ServiceStatusPeriod.started_at.desc())
        .limit(1)
    )


def set_status(db: Session, comp: ServiceComponent, status: str, now: datetime, max_gap: timedelta) -> None:
    """Extend the current period, or close it and open a new one. A long silence becomes "unknown"."""
    current = _open_period(db, comp)
    if current is not None and comp.last_checked_at and now - comp.last_checked_at > max_gap:
        # The portal did not look for a while (worker stopped …): we do not know what happened in between.
        gap_start = comp.last_checked_at + max_gap / 3
        current.ended_at = gap_start
        if current.status != "unknown":
            db.add(ServiceStatusPeriod(component_id=comp.id, status="unknown", started_at=gap_start, ended_at=now))
        else:
            current.ended_at = now
        current = None
    if current is None or current.status != status:
        if current is not None:
            current.ended_at = now
        db.add(ServiceStatusPeriod(component_id=comp.id, status=status, started_at=now))
        comp.status_since = now
    comp.status = status
    comp.last_checked_at = now


def apply_reading(
    db: Session,
    provider: Provider,
    reading: Reading | None,
    error: str | None,
    now: datetime,
    max_gap: timedelta,
) -> None:
    row = db.get(ServiceProvider, provider.key)
    if row is None:
        row = ServiceProvider(key=provider.key, name=provider.name, page_url=provider.page_url, incidents=[])
        db.add(row)
    row.name, row.page_url, row.last_checked_at = provider.name, provider.page_url, now
    existing = {
        c.key: c for c in db.scalars(select(ServiceComponent).where(ServiceComponent.provider_key == provider.key))
    }
    if reading is None:
        row.error = error or "unknown error"
        for comp in existing.values():
            if not comp.retired:
                set_status(db, comp, "unknown", now, max_gap)
                comp.note = "The status page could not be read"
        return
    row.error = None
    row.last_success_at = now
    row.incidents = [i.as_dict() for i in reading.incidents]
    seen: set[str] = set()
    for pos, r in enumerate(reading.components):
        if r.key in seen:
            continue
        seen.add(r.key)
        comp = existing.get(r.key)
        if comp is None:
            comp = ServiceComponent(
                provider_key=provider.key,
                key=r.key,
                name=r.name,
                status=r.status,
                status_since=now,
                first_seen_at=now,
                last_checked_at=now,
            )
            db.add(comp)
            db.flush()
        comp.name, comp.group_name, comp.position, comp.note, comp.retired = r.name, r.group, pos, r.note, False
        set_status(db, comp, r.status, now, max_gap)
    for key, comp in existing.items():
        if key in seen or comp.retired:
            continue
        if reading.complete:
            comp.retired = True  # no longer listed by the provider
            if (p := _open_period(db, comp)) is not None:
                p.ended_at = now
        else:
            set_status(db, comp, "unknown", now, max_gap)
            comp.note = "Could not be checked this time"


def check_all(
    interval: timedelta,
    fetcher_factory: Callable[[], Fetcher] | None = None,
    providers: Iterable[Provider] = PROVIDERS,
) -> bool:
    """Read every status page once and record the result. False if another check is already running."""
    make = fetcher_factory or (lambda: Fetcher(timeout=20.0, max_attempts=2, backoff_base=2.0, min_interval=0.5))
    max_gap = interval * 3
    with get_lock_engine().connect() as lock_conn:
        if not try_advisory_lock(lock_conn, LOCK_SERVICE_STATUS):
            return False
        lock_conn.commit()
        with make() as fetcher:
            for provider in providers:
                reading: Reading | None = None
                error: str | None = None
                try:
                    reading = provider.read(fetcher)
                except Exception as e:  # noqa: BLE001 — one broken page must not stop the others
                    error = str(e) or type(e).__name__
                    log.warning("service status check failed", extra={"provider": provider.key, "error": error})
                with session_scope() as db:
                    apply_reading(db, provider, reading, error, utcnow(), max_gap)
        with session_scope() as db:
            db.execute(
                delete(ServiceStatusPeriod).where(ServiceStatusPeriod.ended_at < utcnow() - timedelta(days=KEEP_DAYS))
            )
    return True


# --- reporting ------------------------------------------------------------------------------------------
def _durations(periods: list[ServiceStatusPeriod], start: datetime, end: datetime) -> dict[str, float]:
    out: dict[str, float] = {}
    for p in periods:
        a = max(start, p.started_at)
        b = min(end, p.ended_at or end)
        if b > a:
            out[p.status] = out.get(p.status, 0.0) + (b - a).total_seconds()
    return out


def uptime(durations: dict[str, float]) -> float | None:
    known = sum(v for k, v in durations.items() if k != "unknown")
    if known <= 0:
        return None
    down = sum(v for k, v in durations.items() if k in DOWN)
    return round(100.0 * (known - down) / known, 3)


def _worst(durations: dict[str, float]) -> str | None:
    states = [s for s, v in durations.items() if v > 0 and s != "unknown"]
    if not states:
        return "unknown" if durations.get("unknown") else None
    return max(states, key=lambda s: RANK.get(s, 0))


def component_history(
    periods: list[ServiceStatusPeriod], now: datetime, tz: ZoneInfo, days: int = DAY_BARS
) -> tuple[dict[str, float | None], list[dict[str, object]]]:
    windows = {name: uptime(_durations(periods, now - span, now)) for name, span in UPTIME_WINDOWS.items()}
    today = now.astimezone(tz).date()
    bars: list[dict[str, object]] = []
    for i in range(days - 1, -1, -1):
        d: date = today - timedelta(days=i)
        start = datetime.combine(d, datetime.min.time(), tz)
        end = min(start + timedelta(days=1), now)
        dur = _durations(periods, start, end)
        bars.append(
            {
                "date": d.isoformat(),
                "uptime": uptime(dur),
                "worst": _worst(dur),
                "down_minutes": round(sum(v for k, v in dur.items() if k in DOWN) / 60),
                "degraded_minutes": round(dur.get("degraded", 0) / 60),
                "maintenance_minutes": round(dur.get("maintenance", 0) / 60),
                "unknown_minutes": round(dur.get("unknown", 0) / 60),
            }
        )
    return windows, bars


def overview(db: Session, timezone: str, now: datetime | None = None) -> dict[str, object]:
    now = now or utcnow()
    tz = ZoneInfo(timezone)
    since = now - timedelta(days=DAY_BARS + 1)
    rows = {p.key: p for p in db.scalars(select(ServiceProvider))}
    comps = db.scalars(
        select(ServiceComponent)
        .where(ServiceComponent.retired.is_(False))
        .order_by(ServiceComponent.provider_key, ServiceComponent.position)
    ).all()
    periods: dict[int, list[ServiceStatusPeriod]] = {}
    if comps:
        for p in db.scalars(
            select(ServiceStatusPeriod)
            .where(
                ServiceStatusPeriod.component_id.in_([c.id for c in comps]),
                or_(ServiceStatusPeriod.ended_at.is_(None), ServiceStatusPeriod.ended_at > since),
            )
            .order_by(ServiceStatusPeriod.started_at)
        ):
            periods.setdefault(p.component_id, []).append(p)
    providers = []
    for prov in PROVIDERS:
        row = rows.get(prov.key)
        items = []
        for c in (c for c in comps if c.provider_key == prov.key):
            windows, bars = component_history(periods.get(c.id, []), now, tz)
            items.append(
                {
                    "id": c.id,
                    "name": c.name,
                    "group": c.group_name,
                    "status": c.status,
                    "note": c.note,
                    "status_since": c.status_since,
                    "last_checked_at": c.last_checked_at,
                    "measured_since": c.first_seen_at,
                    "uptime": windows,
                    "days": bars,
                }
            )
        states = [i["status"] for i in items]
        known = [s for s in states if s != "unknown"]
        overall = max(known, key=lambda s: RANK.get(str(s), 0)) if known else "unknown"
        providers.append(
            {
                "key": prov.key,
                "name": prov.name,
                "page_url": prov.page_url,
                "status": overall,
                "unknown_components": len(states) - len(known),
                "last_checked_at": row.last_checked_at if row else None,
                "last_success_at": row.last_success_at if row else None,
                "error": row.error if row else None,
                "incidents": row.incidents if row else [],
                "components": items,
            }
        )
    return {"generated_at": now, "providers": providers}
