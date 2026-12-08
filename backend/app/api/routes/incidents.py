"""/api/incidents — overview of recent cyberattacks, breaches and ransomware claims."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta
from typing import Literal
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Query
from pydantic import BaseModel
from sqlalchemy import Select, func, or_, select

from app.api.deps import CurrentUser, DbDep, SettingsDep
from app.models import Incident, Source
from app.models.base import utcnow

router = APIRouter(prefix="/api/incidents", tags=["incidents"])

Kind = Literal["breach", "ransomware", "attack"]
Verification = Literal["verified", "claimed", "reported", "unverified"]
DACH = ("CH", "DE", "AT")


class IncidentOut(BaseModel):
    id: int
    kind: str
    verification: str
    organisation: str | None
    domain: str | None
    title: str
    summary: str
    url: str
    occurred_at: datetime | None
    disclosed_at: datetime
    country: str | None
    sector: str | None
    threat_actor: str | None
    records_affected: int | None
    data_classes: list[str]
    tags: list[str]
    source_key: str
    source_name: str


class IncidentPage(BaseModel):
    items: list[IncidentOut]
    total: int
    page: int
    page_size: int


def _filtered(
    *,
    q: str | None,
    kind: list[str],
    verification: list[str],
    country: list[str],
    dach: bool,
    sector: str | None,
    actor: str | None,
    date_from: date | None,
    date_to: date | None,
    tz: str,
) -> Select:
    stmt = select(Incident, Source).join(Source, Source.id == Incident.source_id)
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Incident.title.ilike(like),
                Incident.organisation.ilike(like),
                Incident.domain.ilike(like),
                Incident.summary.ilike(like),
                Incident.threat_actor.ilike(like),
            )
        )
    if kind:
        stmt = stmt.where(Incident.kind.in_(kind))
    if verification:
        stmt = stmt.where(Incident.verification.in_(verification))
    countries = [c.upper() for c in country] + (list(DACH) if dach else [])
    if countries:
        stmt = stmt.where(Incident.country.in_(countries))
    if sector:
        stmt = stmt.where(Incident.sector == sector)
    if actor:
        stmt = stmt.where(Incident.threat_actor == actor)
    zone = ZoneInfo(tz)
    if date_from:
        stmt = stmt.where(Incident.disclosed_at >= datetime.combine(date_from, time.min, zone))
    if date_to:
        stmt = stmt.where(Incident.disclosed_at < datetime.combine(date_to + timedelta(days=1), time.min, zone))
    return stmt


def _out(i: Incident, s: Source) -> IncidentOut:
    return IncidentOut(
        id=i.id,
        kind=i.kind,
        verification=i.verification,
        organisation=i.organisation,
        domain=i.domain,
        title=i.title,
        summary=i.summary,
        url=i.url,
        occurred_at=i.occurred_at,
        disclosed_at=i.disclosed_at,
        country=i.country,
        sector=i.sector,
        threat_actor=i.threat_actor,
        records_affected=i.records_affected,
        data_classes=list(i.data_classes or []),
        tags=list(i.tags or []),
        source_key=s.key,
        source_name=s.name,
    )


@router.get("", response_model=IncidentPage)
def list_incidents(
    _: CurrentUser,
    db: DbDep,
    settings: SettingsDep,
    q: str | None = None,
    kind: list[Kind] = Query(default=[]),
    verification: list[Verification] = Query(default=[]),
    country: list[str] = Query(default=[]),
    dach: bool = False,
    sector: str | None = None,
    actor: str | None = None,
    date_from: date | None = None,
    date_to: date | None = None,
    page: int = Query(default=1, ge=1, le=10_000),
    page_size: int = Query(default=30, ge=1, le=100),
) -> IncidentPage:
    stmt = _filtered(
        q=q,
        kind=list(kind),
        verification=list(verification),
        country=country,
        dach=dach,
        sector=sector,
        actor=actor,
        date_from=date_from,
        date_to=date_to,
        tz=settings.scheduler_timezone,
    )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.execute(
        stmt.order_by(Incident.disclosed_at.desc(), Incident.id.desc()).offset((page - 1) * page_size).limit(page_size)
    ).all()
    return IncidentPage(items=[_out(i, s) for i, s in rows], total=total, page=page, page_size=page_size)


@router.get("/facets")
def facets(_: CurrentUser, db: DbDep) -> dict[str, object]:
    def counts(col, limit: int = 40) -> list[dict[str, object]]:
        rows = db.execute(
            select(col, func.count()).where(col.is_not(None)).group_by(col).order_by(func.count().desc()).limit(limit)
        ).all()
        return [{"key": k, "count": n} for k, n in rows]

    return {
        "kinds": counts(Incident.kind),
        "verification": counts(Incident.verification),
        "countries": counts(Incident.country),
        "sectors": counts(Incident.sector),
        "actors": counts(Incident.threat_actor, 30),
    }


def incident_summary(db: DbDep) -> dict[str, object]:
    now = utcnow()
    week = now - timedelta(days=7)

    def count(*conds) -> int:
        return db.scalar(select(func.count()).select_from(Incident).where(*conds)) or 0

    latest = db.execute(select(Incident, Source).join(Source).order_by(Incident.disclosed_at.desc()).limit(6)).all()
    return {
        "last_7d": count(Incident.disclosed_at >= week),
        "ransomware_7d": count(Incident.kind == "ransomware", Incident.disclosed_at >= week),
        "dach_7d": count(Incident.country.in_(DACH), Incident.disclosed_at >= week),
        "latest": [_out(i, s).model_dump() for i, s in latest],
    }
