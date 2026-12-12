"""/api/vulnerabilities — matched vulnerabilities with filters, and full detail per CVE."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta
from typing import Any, Literal
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import Select, case, exists, false, func, or_, select
from sqlalchemy.orm import selectinload

from app.api.csvexport import EXPORT_LIMIT, csv_response
from app.api.deps import CurrentUser, DbDep, SettingsDep, get_current_user
from app.models import (
    DeviceExposure,
    Product,
    User,
    Vulnerability,
    VulnerabilityAssignment,
    VulnerabilityHistory,
    VulnerabilityMatch,
    VulnerabilityTriage,
)
from app.models.base import utcnow
from app.vulns.epss import HIGH_EPSS
from app.vulns.sla import due_date_expr, load_policy
from app.vulns.triage import HANDLED, set_triage

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])

Confidence = Literal["confirmed", "potential", "unconfirmed"]
TriageStatus = Literal["open", "in_progress", "patched", "not_affected", "risk_accepted"]
Severity = Literal["critical", "high", "medium", "low", "none", "unknown"]
CONFIDENCE_RANK = {"confirmed": 3, "potential": 2, "unconfirmed": 1}
SEVERITY_RANK = case(
    {"critical": 5, "high": 4, "medium": 3, "low": 2, "none": 1}, value=Vulnerability.severity, else_=0
)


class MatchOut(BaseModel):
    product_id: int
    product_name: str
    confidence: str
    matched_versions: list[str]
    reasons: list[str] | None = None


class TriageOut(BaseModel):
    status: str
    note: str
    updated_at: datetime
    updated_by: str | None


class AssignmentOut(BaseModel):
    owner: str
    ticket: str
    updated_at: datetime
    updated_by: str | None


class VulnOut(BaseModel):
    cve_id: str
    title: str
    severity: str
    cvss_score: float | None
    cvss_version: str | None
    msrc_severity: str | None
    impact: str | None
    published_at: datetime | None
    first_seen_at: datetime
    exploited: bool
    publicly_disclosed: bool
    is_kev: bool
    kev_date_added: date | None
    kev_due_date: date | None
    kev_ransomware: str | None
    epss_score: float | None
    epss_percentile: float | None
    msrc_release: str | None
    due_date: date | None = None
    # Microsoft Defender: devices currently exposed (None = no Defender data for this CVE)
    devices_exposed: int | None = None
    has_patch: bool
    patches: list[dict[str, Any]]
    sources: list[str]
    matches: list[MatchOut]
    best_confidence: str | None
    links: dict[str, str]
    triage: TriageOut | None = None
    assignment: AssignmentOut | None = None


class VulnPage(BaseModel):
    items: list[VulnOut]
    total: int
    page: int
    page_size: int


def links(v: Vulnerability) -> dict[str, str]:
    out = {"nvd": f"https://nvd.nist.gov/vuln/detail/{v.cve_id}"}
    if "msrc" in (v.sources or []):
        out["msrc"] = f"https://msrc.microsoft.com/update-guide/vulnerability/{v.cve_id}"
    if v.is_kev:
        out["kev"] = f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={v.cve_id}"
    return out


def _triage_out(t: VulnerabilityTriage | None, users: dict[int, str]) -> TriageOut | None:
    if t is None:
        return None
    return TriageOut(status=t.status, note=t.note, updated_at=t.updated_at, updated_by=users.get(t.updated_by or 0))


def _triage_map(db, ids: list[int]) -> tuple[dict[int, VulnerabilityTriage], dict[int, str]]:
    if not ids:
        return {}, {}
    rows = db.scalars(select(VulnerabilityTriage).where(VulnerabilityTriage.vulnerability_id.in_(ids))).all()
    user_ids = {t.updated_by for t in rows if t.updated_by}
    users = dict(db.execute(select(User.id, User.username).where(User.id.in_(user_ids))).all()) if user_ids else {}
    return {t.vulnerability_id: t for t in rows}, users


def _assignment_map(db, ids: list[int]) -> dict[int, AssignmentOut]:  # noqa: ANN001
    if not ids:
        return {}
    rows = db.scalars(select(VulnerabilityAssignment).where(VulnerabilityAssignment.vulnerability_id.in_(ids))).all()
    user_ids = {a.updated_by for a in rows if a.updated_by}
    users = dict(db.execute(select(User.id, User.username).where(User.id.in_(user_ids))).all()) if user_ids else {}
    return {
        a.vulnerability_id: AssignmentOut(
            owner=a.owner, ticket=a.ticket, updated_at=a.updated_at, updated_by=users.get(a.updated_by or 0)
        )
        for a in rows
    }


def _exposure_map(db, cve_ids: list[str]) -> dict[str, DeviceExposure]:  # noqa: ANN001
    if not cve_ids:
        return {}
    return {e.cve_id: e for e in db.scalars(select(DeviceExposure).where(DeviceExposure.cve_id.in_(cve_ids))).all()}


def _out(
    v: Vulnerability,
    matches: list[VulnerabilityMatch],
    with_reasons: bool = False,
    triage: TriageOut | None = None,
    due: date | None = None,
    devices: int | None = None,
    assignment: AssignmentOut | None = None,
) -> VulnOut:
    ms = sorted(matches, key=lambda m: (-CONFIDENCE_RANK.get(m.confidence, 0), m.product.name))
    return VulnOut(
        cve_id=v.cve_id,
        title=v.title,
        severity=v.severity,
        cvss_score=v.cvss_score,
        cvss_version=v.cvss_version,
        msrc_severity=v.msrc_severity,
        impact=v.impact,
        published_at=v.published_at,
        first_seen_at=v.first_seen_at,
        exploited=v.exploited,
        publicly_disclosed=v.publicly_disclosed,
        is_kev=v.is_kev,
        kev_date_added=v.kev_date_added,
        kev_due_date=v.kev_due_date,
        kev_ransomware=v.kev_ransomware,
        epss_score=v.epss_score,
        epss_percentile=v.epss_percentile,
        msrc_release=v.msrc_release,
        # Decided CVEs have no deadline any more.
        due_date=due if triage is None or triage.status == "in_progress" else None,
        devices_exposed=devices,
        has_patch=v.has_patch,
        patches=(v.patches or [])[:10],
        sources=v.sources or [],
        matches=[
            MatchOut(
                product_id=m.product_id,
                product_name=m.product.name,
                confidence=m.confidence,
                matched_versions=list(m.matched_versions or []),
                reasons=m.reasons if with_reasons else None,
            )
            for m in ms
        ],
        best_confidence=ms[0].confidence if ms else None,
        links=links(v),
        triage=triage,
        assignment=assignment,
    )


def priority_condition():
    """ "Priority" view: what to look at first while most matches are only *potential* — actively exploited
    (incl. CISA KEV), critical, or likely to be exploited soon (EPSS ≥ 10 %)."""
    return or_(
        Vulnerability.exploited.is_(True),
        Vulnerability.is_kev.is_(True),
        Vulnerability.severity == "critical",
        Vulnerability.epss_score >= HIGH_EPSS,
    )


def my_names(user: User) -> list[str]:
    """Owner names that mean "me": the user name and the display name."""
    return [n for n in {user.username, user.display_name or ""} if n]


def filtered(
    *,
    q: str | None,
    confidence: list[str],
    severity: list[str],
    exploited: bool,
    kev: bool,
    product_id: list[int],
    published_from: date | None,
    published_to: date | None,
    tz: str,
    triage: list[str] | None = None,
    release: str | None = None,
    min_epss: float | None = None,
    due: str | None = None,
    due_expr=None,
    exposed: bool = False,
    owners: list[str] | None = None,
    focus: bool = False,
) -> Select:
    stmt = select(Vulnerability)
    match_cond = [VulnerabilityMatch.vulnerability_id == Vulnerability.id]
    if confidence:
        match_cond.append(VulnerabilityMatch.confidence.in_(confidence))
    if product_id:
        match_cond.append(VulnerabilityMatch.product_id.in_(product_id))
    stmt = stmt.where(exists().where(*match_cond))
    if q:
        term = q.strip()
        stmt = stmt.where(or_(Vulnerability.cve_id.ilike(f"%{term}%"), Vulnerability.title.ilike(f"%{term}%")))
    if severity:
        stmt = stmt.where(Vulnerability.severity.in_(severity))
    if exploited:
        stmt = stmt.where(Vulnerability.exploited.is_(True))
    if kev:
        stmt = stmt.where(Vulnerability.is_kev.is_(True))
    if release:
        stmt = stmt.where(Vulnerability.msrc_release == release)
    if exposed:
        stmt = stmt.where(exists().where(DeviceExposure.cve_id == Vulnerability.cve_id))
    if owners:
        stmt = stmt.where(
            exists().where(
                VulnerabilityAssignment.vulnerability_id == Vulnerability.id,
                func.lower(VulnerabilityAssignment.owner).in_([o.strip().lower() for o in owners if o.strip()]),
            )
        )
    if focus:
        stmt = stmt.where(priority_condition())
    if min_epss:
        stmt = stmt.where(Vulnerability.epss_score >= min_epss)
    if due and due_expr is not None:
        today = utcnow().astimezone(ZoneInfo(tz)).date()
        limit = today if due == "overdue" else today + timedelta(days=7)
        cmp = due_expr < limit if due == "overdue" else due_expr <= limit
        handled = exists().where(
            VulnerabilityTriage.vulnerability_id == Vulnerability.id, VulnerabilityTriage.status.in_(HANDLED)
        )
        stmt = stmt.where(cmp, ~handled)
    if triage:
        decided = select(VulnerabilityTriage.vulnerability_id).where(
            VulnerabilityTriage.status.in_([t for t in triage if t != "open"])
        )
        cond = Vulnerability.id.in_(decided)
        if "open" in triage:
            cond = or_(cond, ~exists().where(VulnerabilityTriage.vulnerability_id == Vulnerability.id))
        stmt = stmt.where(cond)
    zone = ZoneInfo(tz)
    when = func.coalesce(Vulnerability.published_at, Vulnerability.first_seen_at)
    if published_from:
        stmt = stmt.where(when >= datetime.combine(published_from, time.min, zone))
    if published_to:
        stmt = stmt.where(when < datetime.combine(published_to + timedelta(days=1), time.min, zone))
    return stmt


class VulnFilters:
    """The filter query parameters shared by the list and the CSV export."""

    def __init__(
        self,
        db: DbDep,
        settings: SettingsDep,
        q: str | None = None,
        confidence: list[Confidence] = Query(default=["confirmed", "potential"]),
        severity: list[Severity] = Query(default=[]),
        exploited: bool = False,
        kev: bool = False,
        product_id: list[int] = Query(default=[]),
        published_from: date | None = None,
        published_to: date | None = None,
        triage: list[TriageStatus] = Query(default=[]),
        release: str | None = Query(default=None, max_length=16),
        min_epss: float | None = Query(default=None, ge=0, le=1),
        due: Literal["overdue", "week"] | None = None,
        exposed: bool = False,
        owner: str | None = Query(default=None, max_length=100),
        mine: bool = False,
        focus: Literal["priority", "all"] = "all",
        user: User = Depends(get_current_user),
        sort: Literal["risk", "newest", "cvss", "epss", "due"] = "risk",
    ) -> None:
        self.due_col = due_date_expr(load_policy(db), settings.scheduler_timezone)
        self.sort = sort
        self.stmt = filtered(
            q=q,
            confidence=list(confidence),
            severity=list(severity),
            exploited=exploited,
            kev=kev,
            product_id=product_id,
            published_from=published_from,
            published_to=published_to,
            tz=settings.scheduler_timezone,
            triage=list(triage),
            release=release,
            min_epss=min_epss,
            due=due,
            due_expr=self.due_col,
            exposed=exposed,
            owners=([owner] if owner else []) + (my_names(user) if mine else []) or None,
            focus=focus == "priority",
        )
        if mine and not my_names(user):
            self.stmt = self.stmt.where(false())

    def order(self) -> tuple:
        newest = func.coalesce(Vulnerability.published_at, Vulnerability.first_seen_at).desc()
        return {
            # Exploited first, then likely to be exploited soon (EPSS ≥ 10 %), then severity.
            "risk": (
                Vulnerability.exploited.desc(),
                (func.coalesce(Vulnerability.epss_score, 0) >= HIGH_EPSS).desc(),
                SEVERITY_RANK.desc(),
                Vulnerability.epss_score.desc().nulls_last(),
                Vulnerability.cvss_score.desc().nulls_last(),
                newest,
            ),
            "newest": (newest, Vulnerability.id.desc()),
            "cvss": (Vulnerability.cvss_score.desc().nulls_last(), newest),
            "epss": (Vulnerability.epss_score.desc().nulls_last(), newest),
            "due": (self.due_col.asc().nulls_last(), SEVERITY_RANK.desc(), newest),
        }[self.sort]


@router.get("/export.csv")
def export_vulnerabilities(db: DbDep, _: CurrentUser, f: VulnFilters = Depends()) -> Response:
    """The filtered list as CSV, in the list's order, at most EXPORT_LIMIT rows."""
    rows = db.execute(f.stmt.add_columns(f.due_col.label("due")).order_by(*f.order()).limit(EXPORT_LIMIT)).all()
    ids = [v.id for v, _ in rows]
    names: dict[int, list[str]] = {}
    if ids:
        for vid, name in db.execute(
            select(VulnerabilityMatch.vulnerability_id, Product.name)
            .join(Product, Product.id == VulnerabilityMatch.product_id)
            .where(VulnerabilityMatch.vulnerability_id.in_(ids), VulnerabilityMatch.confidence != "unconfirmed")
            .order_by(Product.name)
        ).all():
            names.setdefault(vid, []).append(name)
    tri, _users = _triage_map(db, ids)
    owners = _assignment_map(db, ids)

    def row(v: Vulnerability, due: date | None) -> list[object]:
        t = tri.get(v.id)
        a = owners.get(v.id)
        return [
            v.cve_id,
            v.title,
            v.severity,
            v.cvss_score,
            "yes" if v.exploited else "no",
            "yes" if v.is_kev else "no",
            f"{v.epss_score * 100:.1f}" if v.epss_score is not None else "",
            v.published_at.date().isoformat() if v.published_at else "",
            due.isoformat() if due and (t is None or t.status == "in_progress") else "",
            t.status if t else "open",
            t.note if t else "",
            a.owner if a else "",
            a.ticket if a else "",
            ", ".join(names.get(v.id, [])),
            v.msrc_release,
            f"https://nvd.nist.gov/vuln/detail/{v.cve_id}",
        ]

    header = [
        "CVE",
        "Title",
        "Severity",
        "CVSS",
        "Exploited",
        "CISA KEV",
        "EPSS %",
        "Published",
        "Due",
        "Status",
        "Note",
        "Owner",
        "Ticket",
        "Products",
        "MSRC release",
        "Link",
    ]
    return csv_response("vulnerabilities", header, (row(v, due) for v, due in rows))


@router.get("/owners")
def owners(_: CurrentUser, db: DbDep) -> list[str]:
    """Owner names in use, most used first — suggestions for the owner field."""
    rows = db.execute(
        select(VulnerabilityAssignment.owner, func.count())
        .where(VulnerabilityAssignment.owner != "")
        .group_by(VulnerabilityAssignment.owner)
        .order_by(func.count().desc(), VulnerabilityAssignment.owner)
        .limit(50)
    ).all()
    return [o for o, _ in rows]


@router.get("", response_model=VulnPage)
def list_vulnerabilities(
    _: CurrentUser,
    db: DbDep,
    f: VulnFilters = Depends(),
    page: int = Query(default=1, ge=1, le=10_000),
    page_size: int = Query(default=25, ge=1, le=100),
) -> VulnPage:
    stmt, due_col, order = f.stmt, f.due_col, f.order()
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.execute(
        stmt.add_columns(due_col.label("due")).order_by(*order).offset((page - 1) * page_size).limit(page_size)
    ).all()
    vulns = [r[0] for r in rows]
    dues = {r[0].id: r[1] for r in rows}
    ids = [v.id for v in vulns]
    matches = (
        db.scalars(
            select(VulnerabilityMatch)
            .options(selectinload(VulnerabilityMatch.product))
            .where(VulnerabilityMatch.vulnerability_id.in_(ids))
        ).all()
        if ids
        else []
    )
    by_vuln: dict[int, list[VulnerabilityMatch]] = {}
    for m in matches:
        by_vuln.setdefault(m.vulnerability_id, []).append(m)
    tri, users = _triage_map(db, ids)
    owners = _assignment_map(db, ids)
    exposure = _exposure_map(db, [v.cve_id for v in vulns])
    items = [
        _out(
            v,
            by_vuln.get(v.id, []),
            triage=_triage_out(tri.get(v.id), users),
            due=dues.get(v.id),
            devices=exposure[v.cve_id].devices if v.cve_id in exposure else None,
            assignment=owners.get(v.id),
        )
        for v in vulns
    ]
    return VulnPage(items=items, total=total, page=page, page_size=page_size)


@router.get("/{cve_id}")
def get_vulnerability(cve_id: str, _: CurrentUser, db: DbDep, settings: SettingsDep) -> dict[str, Any]:
    v = db.scalar(
        select(Vulnerability)
        .options(selectinload(Vulnerability.affected))
        .where(Vulnerability.cve_id == cve_id.upper())
    )
    if v is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Vulnerability not found")
    matches = db.scalars(
        select(VulnerabilityMatch)
        .options(selectinload(VulnerabilityMatch.product))
        .where(VulnerabilityMatch.vulnerability_id == v.id)
    ).all()
    history = db.scalars(
        select(VulnerabilityHistory)
        .where(VulnerabilityHistory.vulnerability_id == v.id)
        .order_by(VulnerabilityHistory.changed_at.desc())
    ).all()
    tri, users = _triage_map(db, [v.id])
    due = db.scalar(select(due_date_expr(load_policy(db), settings.scheduler_timezone)).where(Vulnerability.id == v.id))
    exposure = _exposure_map(db, [v.cve_id]).get(v.cve_id)
    base = _out(
        v,
        list(matches),
        with_reasons=True,
        triage=_triage_out(tri.get(v.id), users),
        due=due,
        devices=exposure.devices if exposure else None,
        assignment=_assignment_map(db, [v.id]).get(v.id),
    ).model_dump()
    affected = [
        {
            "source": a.source,
            "cpe": a.cpe_criteria,
            "product": a.product_name,
            "versions": {
                k: getattr(a, k)
                for k in (
                    "version_start_including",
                    "version_start_excluding",
                    "version_end_including",
                    "version_end_excluding",
                )
                if getattr(a, k)
            },
            "fixed_build": a.fixed_build,
            "kb_articles": a.kb_articles,
        }
        for a in sorted(v.affected, key=lambda a: (a.source, a.product_name or a.cpe_criteria or ""))
    ]
    return {
        **base,
        "description": v.description,
        "cvss_vector": v.cvss_vector,
        "cwes": v.cwes,
        "kev_required_action": v.kev_required_action,
        "mitigations": v.mitigations,
        "references": v.references,
        "last_modified_at": v.last_modified_at,
        "affected": affected,
        "defender": (
            {
                "devices": exposure.devices,
                "products": exposure.products,
                "fixing_kbs": exposure.fixing_kbs,
                "updated_at": exposure.updated_at,
            }
            if exposure
            else None
        ),
        "history": [{"changed_at": h.changed_at, "source": h.source, "changes": h.changes} for h in history[:50]],
    }


def product_counts(db: DbDep) -> dict[int, dict[str, int]]:
    rows = db.execute(
        select(VulnerabilityMatch.product_id, VulnerabilityMatch.confidence, func.count()).group_by(
            VulnerabilityMatch.product_id, VulnerabilityMatch.confidence
        )
    ).all()
    out: dict[int, dict[str, int]] = {}
    for pid, conf, n in rows:
        out.setdefault(pid, {})[conf] = n
    return out


class TriageIn(BaseModel):
    status: TriageStatus
    note: str = Field(default="", max_length=4000)


class BulkTriageIn(TriageIn):
    cve_ids: list[str] = Field(min_length=1, max_length=200)


class AssignmentIn(BaseModel):
    owner: str = Field(default="", max_length=100)
    ticket: str = Field(default="", max_length=300)


class BulkAssignmentIn(BaseModel):
    cve_ids: list[str] = Field(min_length=1, max_length=200)
    owner: str = Field(default="", max_length=100)


def set_assignment(db, v: Vulnerability, owner: str, ticket: str | None, user_id: int | None) -> None:  # noqa: ANN001
    """Set owner and ticket (ticket None = keep). Empty owner and ticket remove the row. History is kept."""
    row = db.get(VulnerabilityAssignment, v.id)
    old_owner, old_ticket = (row.owner, row.ticket) if row else ("", "")
    owner = " ".join(owner.split())
    ticket = old_ticket if ticket is None else ticket.strip()
    if (owner, ticket) == (old_owner, old_ticket):
        return
    if not owner and not ticket:
        if row is not None:
            db.delete(row)
    else:
        if row is None:
            row = VulnerabilityAssignment(vulnerability_id=v.id)
            db.add(row)
        row.owner, row.ticket, row.updated_by, row.updated_at = owner, ticket, user_id, utcnow()
    changes: dict[str, Any] = {}
    if owner != old_owner:
        changes["owner"] = {"old": old_owner or None, "new": owner or None}
    if ticket != old_ticket:
        changes["ticket"] = {"old": old_ticket or None, "new": ticket or None}
    db.add(VulnerabilityHistory(vulnerability_id=v.id, source="assignment", changes=changes))


def _by_cve(db, cve_ids: list[str]) -> list[Vulnerability]:
    wanted = {c.strip().upper() for c in cve_ids}
    found = db.scalars(select(Vulnerability).where(Vulnerability.cve_id.in_(wanted))).all()
    missing = wanted - {v.cve_id for v in found}
    if missing:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Unknown CVE: {', '.join(sorted(missing)[:5])}")
    return list(found)


@router.put("/{cve_id}/triage")
def update_triage(cve_id: str, body: TriageIn, user: CurrentUser, db: DbDep) -> dict[str, Any]:
    (v,) = _by_cve(db, [cve_id])
    set_triage(db, v, body.status, body.note, user.id)
    db.commit()
    tri, users = _triage_map(db, [v.id])
    out = _triage_out(tri.get(v.id), users)
    return {"cve_id": v.cve_id, "triage": out.model_dump() if out else None}


@router.post("/triage")
def bulk_triage(body: BulkTriageIn, user: CurrentUser, db: DbDep) -> dict[str, int]:
    vulns = _by_cve(db, body.cve_ids)
    for v in vulns:
        set_triage(db, v, body.status, body.note, user.id)
    db.commit()
    return {"updated": len(vulns)}


@router.put("/{cve_id}/assignment")
def update_assignment(cve_id: str, body: AssignmentIn, user: CurrentUser, db: DbDep) -> dict[str, Any]:
    (v,) = _by_cve(db, [cve_id])
    set_assignment(db, v, body.owner, body.ticket, user.id)
    db.commit()
    out = _assignment_map(db, [v.id]).get(v.id)
    return {"cve_id": v.cve_id, "assignment": out.model_dump() if out else None}


@router.post("/assignment")
def bulk_assignment(body: BulkAssignmentIn, user: CurrentUser, db: DbDep) -> dict[str, int]:
    """Give several CVEs the same owner (tickets stay as they are)."""
    vulns = _by_cve(db, body.cve_ids)
    for v in vulns:
        set_assignment(db, v, body.owner, None, user.id)
    db.commit()
    return {"updated": len(vulns)}
