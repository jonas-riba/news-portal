"""/api/search — one search box for everything: CVEs, KB articles, news, cyberattacks, tenant posts, products."""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Query
from sqlalchemy import Text, cast, exists, func, or_, select

from app.api.deps import CurrentUser, DbDep
from app.models import Article, Incident, Product, Source, TenantItem, Vulnerability, VulnerabilityMatch

router = APIRouter(prefix="/api/search", tags=["search"])

CVE_RE = re.compile(r"^cve-\d{4}-\d{4,}$", re.I)
KB_RE = re.compile(r"^(?:kb)?(\d{6,8})$", re.I)
PER_GROUP = 6


def _like(term: str) -> str:
    # escape LIKE wildcards typed by the user
    return "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


@router.get("")
def search(_: CurrentUser, db: DbDep, q: str = Query(min_length=2, max_length=100)) -> dict[str, Any]:
    term = q.strip()
    like = _like(term)
    relevant = exists().where(
        VulnerabilityMatch.vulnerability_id == Vulnerability.id,
        VulnerabilityMatch.confidence.in_(("confirmed", "potential")),
    )

    # CVEs: exact id, KB number (MSRC remediation), or words in the title; your products first.
    if CVE_RE.match(term):
        cve_cond = Vulnerability.cve_id == term.upper()
    elif m := KB_RE.match(term):
        cve_cond = cast(Vulnerability.source_data, Text).ilike(f"%{m.group(1)}%")
    else:
        cve_cond = or_(Vulnerability.cve_id.ilike(like), Vulnerability.title.ilike(like))
    when = func.coalesce(Vulnerability.published_at, Vulnerability.first_seen_at)
    cves = db.execute(
        select(Vulnerability, relevant.label("relevant"))
        .where(cve_cond)
        .order_by(relevant.desc(), when.desc())
        .limit(PER_GROUP)
    ).all()

    news = db.execute(
        select(Article, Source.name)
        .join(Source, Source.id == Article.source_id)
        .where(Article.title.ilike(like))
        .order_by(func.coalesce(Article.published_at, Article.collected_at).desc())
        .limit(PER_GROUP)
    ).all()
    incidents = db.scalars(
        select(Incident)
        .where(or_(Incident.organisation.ilike(like), Incident.title.ilike(like)), Incident.duplicate_of_id.is_(None))
        .order_by(Incident.disclosed_at.desc())
        .limit(PER_GROUP)
    ).all()
    tenant = db.scalars(
        select(TenantItem)
        .where(or_(TenantItem.title.ilike(like), TenantItem.external_id.ilike(like)))
        .order_by(TenantItem.last_modified_at.desc().nulls_last())
        .limit(PER_GROUP)
    ).all()
    products = db.scalars(select(Product).where(Product.name.ilike(like)).order_by(Product.name).limit(PER_GROUP)).all()

    return {
        "q": term,
        "cves": [
            {
                "cve_id": v.cve_id,
                "title": v.title,
                "severity": v.severity,
                "exploited": v.exploited,
                "relevant": bool(rel),
                "published_at": v.published_at,
            }
            for v, rel in cves
        ],
        "news": [
            {
                "id": a.id,
                "title": a.title,
                "url": a.url,
                "source_name": src,
                "importance": a.importance,
                "published_at": a.published_at,
            }
            for a, src in news
        ],
        "incidents": [
            {
                "id": i.id,
                "title": i.title,
                "organisation": i.organisation,
                "country": i.country,
                "kind": i.kind,
                "url": i.url,
                "disclosed_at": i.disclosed_at,
            }
            for i in incidents
        ],
        "tenant": [
            {
                "id": t.id,
                "kind": t.kind,
                "external_id": t.external_id,
                "title": t.title,
                "is_resolved": t.is_resolved,
            }
            for t in tenant
        ],
        "products": [{"id": p.id, "name": p.name, "enabled": p.enabled} for p in products],
    }
