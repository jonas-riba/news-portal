"""/api/vulnerabilities — matched vulnerabilities with filters, and full detail per CVE."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta
from typing import Any, Literal
from zoneinfo import ZoneInfo

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import Select, case, exists, func, or_, select
from sqlalchemy.orm import selectinload

from app.api.deps import CurrentUser, DbDep, SettingsDep
from app.models import Vulnerability, VulnerabilityHistory, VulnerabilityMatch

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])

Confidence = Literal["confirmed", "potential", "unconfirmed"]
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
    has_patch: bool
    patches: list[dict[str, Any]]
    sources: list[str]
    matches: list[MatchOut]
    best_confidence: str | None
    links: dict[str, str]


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


def _out(v: Vulnerability, matches: list[VulnerabilityMatch], with_reasons: bool = False) -> VulnOut:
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
    )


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
    zone = ZoneInfo(tz)
    when = func.coalesce(Vulnerability.published_at, Vulnerability.first_seen_at)
    if published_from:
        stmt = stmt.where(when >= datetime.combine(published_from, time.min, zone))
    if published_to:
        stmt = stmt.where(when < datetime.combine(published_to + timedelta(days=1), time.min, zone))
    return stmt


@router.get("", response_model=VulnPage)
def list_vulnerabilities(
    _: CurrentUser,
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
    sort: Literal["risk", "newest", "cvss"] = "risk",
    page: int = Query(default=1, ge=1, le=10_000),
    page_size: int = Query(default=25, ge=1, le=100),
) -> VulnPage:
    stmt = filtered(
        q=q,
        confidence=list(confidence),
        severity=list(severity),
        exploited=exploited,
        kev=kev,
        product_id=product_id,
        published_from=published_from,
        published_to=published_to,
        tz=settings.scheduler_timezone,
    )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    newest = func.coalesce(Vulnerability.published_at, Vulnerability.first_seen_at).desc()
    order = {
        "risk": (
            Vulnerability.exploited.desc(),
            SEVERITY_RANK.desc(),
            Vulnerability.cvss_score.desc().nulls_last(),
            newest,
        ),
        "newest": (newest, Vulnerability.id.desc()),
        "cvss": (Vulnerability.cvss_score.desc().nulls_last(), newest),
    }[sort]
    vulns = db.scalars(stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size)).all()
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
    return VulnPage(items=[_out(v, by_vuln.get(v.id, [])) for v in vulns], total=total, page=page, page_size=page_size)


@router.get("/{cve_id}")
def get_vulnerability(cve_id: str, _: CurrentUser, db: DbDep) -> dict[str, Any]:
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
    base = _out(v, list(matches), with_reasons=True).model_dump()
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
