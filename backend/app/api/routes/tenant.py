"""/api/tenant — the own Microsoft 365 tenant: Service health, Message center, integration settings."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta
from typing import Any, Literal
from zoneinfo import ZoneInfo

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import Select, func, or_, select

from app.api.deps import CurrentUser, DbDep, SettingsDep
from app.collectors.http import Fetcher, FetchError
from app.integrations import tenant
from app.integrations.microsoft import DEFENDER, DEFENDER_SCOPE, GRAPH, GRAPH_SCOPE, MicrosoftClient
from app.models import DeviceExposure, Product, TenantItem
from app.models.base import utcnow
from app.services import entra

router = APIRouter(prefix="/api/tenant", tags=["tenant"])


def _item(i: TenantItem, with_body: bool = False) -> dict[str, Any]:
    out = {
        "id": i.id,
        "kind": i.kind,
        "external_id": i.external_id,
        "title": i.title,
        "services": i.services,
        "category": i.category,
        "severity": i.severity,
        "status": i.status,
        "feature": i.feature,
        "is_major_change": i.is_major_change,
        "is_resolved": i.is_resolved,
        "action_required_by": i.action_required_by,
        "start_at": i.start_at,
        "end_at": i.end_at,
        "last_modified_at": i.last_modified_at,
        "first_seen_at": i.first_seen_at,
        "summary": i.summary,
        "tags": i.tags,
    }
    if with_body:
        out["body_text"] = i.body_text
    return out


def tenant_summary(db, now: datetime | None = None) -> dict[str, Any]:  # noqa: ANN001
    now = now or utcnow()
    issues = select(func.count()).select_from(TenantItem).where(TenantItem.kind == "issue", ~TenantItem.is_resolved)
    msgs = select(func.count()).select_from(TenantItem).where(TenantItem.kind == "message")
    return {
        "has_data": db.scalar(select(TenantItem.id).limit(1)) is not None,
        "active_incidents": db.scalar(issues.where(TenantItem.category == "incident")) or 0,
        "active_advisories": db.scalar(issues.where(TenantItem.category == "advisory")) or 0,
        "action_required_30d": db.scalar(
            msgs.where(TenantItem.action_required_by >= now, TenantItem.action_required_by <= now + timedelta(days=30))
        )
        or 0,
        "major_changes_30d": db.scalar(
            msgs.where(TenantItem.is_major_change.is_(True), TenantItem.first_seen_at >= now - timedelta(days=30))
        )
        or 0,
        "exposed_cves": db.scalar(select(func.count()).select_from(DeviceExposure)) or 0,
    }


@router.get("/status")
def get_status(_: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, Any]:
    intune_products = db.scalar(select(func.count()).select_from(Product).where(Product.version_source == "intune"))
    exposure_at = db.scalar(select(func.max(DeviceExposure.updated_at)))
    return {
        "configured": settings.microsoft_configured,
        "tenant_id": settings.ms_tenant_id,
        "client_id": settings.ms_client_id,
        "entra_login": entra.enabled(settings),
        "entra_roles": {"admin": settings.entra_admin_role, "reader": settings.entra_reader_role},
        "switches": tenant.load_switches(db),
        "intune_products": intune_products or 0,
        "defender_synced_at": exposure_at,
        "summary": tenant_summary(db),
    }


class SwitchesIn(BaseModel):
    service_health: bool | None = None
    message_center: bool | None = None
    intune_versions: bool | None = None
    defender: bool | None = None


@router.put("/switches")
def put_switches(body: SwitchesIn, user: CurrentUser, db: DbDep) -> dict[str, bool]:
    out = tenant.save_switches(db, body.model_dump(exclude_none=True), user.id)
    db.commit()
    return out


@router.post("/test")
def test_connection(_: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, Any]:
    """Token + one small read per enabled integration; reports each permission separately."""
    if not settings.microsoft_configured:
        raise HTTPException(status.HTTP_409_CONFLICT, "MS_TENANT_ID, MS_CLIENT_ID and MS_CLIENT_SECRET are not set.")
    sw = tenant.load_switches(db)
    checks: list[tuple[str, bool, str, str]] = [
        ("Service health", sw["service_health"], f"{GRAPH}/admin/serviceAnnouncement/healthOverviews", GRAPH_SCOPE),
        ("Message center", sw["message_center"], f"{GRAPH}/admin/serviceAnnouncement/messages", GRAPH_SCOPE),
        ("Intune devices", sw["intune_versions"], f"{GRAPH}/deviceManagement/managedDevices", GRAPH_SCOPE),
        (
            "Defender vulnerabilities",
            sw["defender"],
            f"{DEFENDER}/vulnerabilities/machinesVulnerabilities",
            DEFENDER_SCOPE,
        ),
    ]
    results: dict[str, str] = {}
    with Fetcher(timeout=20.0, max_attempts=1, min_interval=0) as f:
        client = MicrosoftClient(settings, f)
        for name, on, url, scope in checks:
            if not on:
                results[name] = "switched off"
                continue
            try:
                client.get_json(url, scope, {"$top": "1"})
                results[name] = "ok"
            except FetchError as e:
                results[name] = str(e)[:400]
    return {"results": results}


def _filtered_items(
    kind: str,
    q: str | None,
    service: list[str],
    category: list[str],
    active: bool,
    major: bool,
    action: bool,
    date_from: date | None = None,
    date_to: date | None = None,
    tz: str = "UTC",
) -> Select:
    stmt = select(TenantItem).where(TenantItem.kind == kind)
    if date_from or date_to:
        # last change of the incident / post (Graph lastModifiedDateTime), in local dates
        when = func.coalesce(TenantItem.last_modified_at, TenantItem.start_at, TenantItem.first_seen_at)
        zone = ZoneInfo(tz)
        if date_from:
            stmt = stmt.where(when >= datetime.combine(date_from, time.min, zone))
        if date_to:
            stmt = stmt.where(when < datetime.combine(date_to + timedelta(days=1), time.min, zone))
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(TenantItem.title.ilike(like), TenantItem.external_id.ilike(like), TenantItem.body_text.ilike(like))
        )
    if service:
        stmt = stmt.where(TenantItem.services.overlap(service))
    if category:
        stmt = stmt.where(TenantItem.category.in_(category))
    if active:
        stmt = stmt.where(~TenantItem.is_resolved)
    if major:
        stmt = stmt.where(TenantItem.is_major_change.is_(True))
    if action:
        stmt = stmt.where(TenantItem.action_required_by.is_not(None))
    return stmt


@router.get("/items")
def list_items(
    _: CurrentUser,
    db: DbDep,
    settings: SettingsDep,
    kind: Literal["issue", "message"] = "issue",
    q: str | None = Query(default=None, max_length=200),
    service: list[str] = Query(default=[]),
    category: list[str] = Query(default=[]),
    active: bool = False,
    major: bool = False,
    action: bool = False,
    sort: Literal["updated", "action"] = "updated",
    date_from: date | None = None,
    date_to: date | None = None,
    page: int = Query(default=1, ge=1, le=10_000),
    page_size: int = Query(default=25, ge=1, le=100),
) -> dict[str, Any]:
    stmt = _filtered_items(
        kind, q, service, category, active, major, action, date_from, date_to, settings.scheduler_timezone
    )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    if sort == "action":
        order = (TenantItem.action_required_by.asc().nulls_last(), TenantItem.last_modified_at.desc().nulls_last())
    else:
        order = (TenantItem.is_resolved.asc(), TenantItem.last_modified_at.desc().nulls_last(), TenantItem.id.desc())
    rows = db.scalars(stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size)).all()
    return {"items": [_item(i) for i in rows], "total": total, "page": page, "page_size": page_size}


@router.get("/items/{item_id}")
def get_item(item_id: int, _: CurrentUser, db: DbDep) -> dict[str, Any]:
    i = db.get(TenantItem, item_id)
    if i is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    return _item(i, with_body=True)


@router.get("/facets")
def facets(_: CurrentUser, db: DbDep, kind: Literal["issue", "message"] = "issue") -> dict[str, Any]:
    services = db.execute(
        select(func.unnest(TenantItem.services).label("s"), func.count())
        .where(TenantItem.kind == kind)
        .group_by("s")
        .order_by(func.count().desc())
    ).all()
    cats = db.execute(
        select(TenantItem.category, func.count())
        .where(TenantItem.kind == kind, TenantItem.category.is_not(None))
        .group_by(TenantItem.category)
    ).all()
    return {
        "services": [{"key": s, "count": n} for s, n in services],
        "categories": [{"key": c, "count": n} for c, n in cats],
    }
