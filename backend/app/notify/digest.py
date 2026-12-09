"""What is worth telling the administrator since the last notification.

- News: articles first collected in the window with importance high or critical (published in the
  last 14 days, so the backfill of a newly added source does not flood the digest).
- Vulnerabilities: CVEs matched to the inventory (confirmed / potential), not yet decided as patched /
  not affected / risk accepted, that are exploited, in CISA KEV or critical — and that are new in the
  window: newly matched, or became exploited / KEV / more severe.
- Cyberattacks: entries collected in the window, DACH only by default (or all, or none).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, exists, func, or_, select
from sqlalchemy.dialects.postgresql import array
from sqlalchemy.orm import Session

from app.models import (
    Article,
    Incident,
    Source,
    Vulnerability,
    VulnerabilityHistory,
    VulnerabilityMatch,
    VulnerabilityTriage,
)
from app.vulns.triage import HANDLED

DACH = ("CH", "DE", "AT")
LIMIT = 15


@dataclass
class Digest:
    since: datetime
    until: datetime
    news: list[dict[str, Any]] = field(default_factory=list)
    vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    incidents: list[dict[str, Any]] = field(default_factory=list)
    more: dict[str, int] = field(default_factory=dict)  # items beyond LIMIT per section

    @property
    def empty(self) -> bool:
        return not (self.news or self.vulnerabilities or self.incidents)

    def headline(self) -> str:
        parts = []
        if self.vulnerabilities:
            n = len(self.vulnerabilities) + self.more.get("vulnerabilities", 0)
            parts.append(f"{n} vulnerabilit{'y' if n == 1 else 'ies'} to review")
        if self.news:
            n = len(self.news) + self.more.get("news", 0)
            parts.append(f"{n} important news item{'s' if n != 1 else ''}")
        if self.incidents:
            n = len(self.incidents) + self.more.get("incidents", 0)
            parts.append(f"{n} cyberattack{'s' if n != 1 else ''}")
        return ", ".join(parts) or "nothing new"


def _limited(rows: list[Any], key: str, digest: Digest) -> list[Any]:
    if len(rows) > LIMIT:
        digest.more[key] = len(rows) - LIMIT
    return rows[:LIMIT]


def build_digest(db: Session, since: datetime, until: datetime, cfg: dict[str, Any]) -> Digest:
    d = Digest(since=since, until=until)

    if cfg.get("news", True):
        rank = func.array_position(array(["critical", "high"]), Article.importance)
        rows = db.execute(
            select(Article, Source.name)
            .join(Source, Source.id == Article.source_id)
            .where(
                Article.collected_at >= since,
                Article.collected_at < until,
                Article.importance.in_(("critical", "high")),
                func.coalesce(Article.published_at, Article.collected_at) >= until - timedelta(days=14),
            )
            .order_by(rank, Article.relevance_score.desc(), Article.published_at.desc().nulls_last())
        ).all()
        d.news = [
            {
                "id": a.id,
                "title": a.title,
                "url": a.url,
                "importance": a.importance,
                "source": src,
                "categories": list(a.categories or []),
            }
            for a, src in _limited(list(rows), "news", d)
        ]

    if cfg.get("vulnerabilities", True):
        relevant = exists().where(
            VulnerabilityMatch.vulnerability_id == Vulnerability.id,
            VulnerabilityMatch.confidence.in_(("confirmed", "potential")),
        )
        newly_matched = exists().where(
            VulnerabilityMatch.vulnerability_id == Vulnerability.id,
            VulnerabilityMatch.confidence.in_(("confirmed", "potential")),
            VulnerabilityMatch.first_matched_at >= since,
        )
        escalated = exists().where(
            VulnerabilityHistory.vulnerability_id == Vulnerability.id,
            VulnerabilityHistory.changed_at >= since,
            VulnerabilityHistory.source != "triage",
            VulnerabilityHistory.changes.has_any(array(["exploited", "is_kev", "severity"])),
        )
        decided = exists().where(
            VulnerabilityTriage.vulnerability_id == Vulnerability.id, VulnerabilityTriage.status.in_(HANDLED)
        )
        serious = or_(
            Vulnerability.exploited.is_(True), Vulnerability.is_kev.is_(True), Vulnerability.severity == "critical"
        )
        vulns = db.scalars(
            select(Vulnerability)
            .where(relevant, ~decided, serious, or_(newly_matched, escalated))
            .order_by(
                Vulnerability.is_kev.desc(),
                Vulnerability.exploited.desc(),
                Vulnerability.cvss_score.desc().nulls_last(),
            )
        ).all()
        vulns = _limited(list(vulns), "vulnerabilities", d)
        products: dict[int, list[str]] = {}
        if vulns:
            from app.models import Product

            for vid, name in db.execute(
                select(VulnerabilityMatch.vulnerability_id, Product.name)
                .join(Product, Product.id == VulnerabilityMatch.product_id)
                .where(
                    VulnerabilityMatch.vulnerability_id.in_([v.id for v in vulns]),
                    VulnerabilityMatch.confidence.in_(("confirmed", "potential")),
                )
                .order_by(Product.name)
            ).all():
                products.setdefault(vid, []).append(name)
        d.vulnerabilities = [
            {
                "cve_id": v.cve_id,
                "title": v.title,
                "severity": v.severity,
                "cvss_score": v.cvss_score,
                "is_kev": v.is_kev,
                "exploited": v.exploited,
                "kev_due_date": v.kev_due_date.isoformat() if v.kev_due_date else None,
                "products": products.get(v.id, []),
            }
            for v in vulns
        ]

    scope = cfg.get("incidents", "dach")
    if scope in ("dach", "all"):
        conds = [
            Incident.collected_at >= since,
            Incident.collected_at < until,
            Incident.disclosed_at >= until - timedelta(days=7),
        ]
        if scope == "dach":
            conds.append(Incident.country.in_(DACH))
        rows = db.scalars(select(Incident).where(and_(*conds)).order_by(Incident.disclosed_at.desc())).all()
        d.incidents = [
            {
                "id": i.id,
                "title": i.organisation or i.title,
                "url": i.url,
                "kind": i.kind,
                "verification": i.verification,
                "country": i.country,
                "threat_actor": i.threat_actor,
            }
            for i in _limited(list(rows), "incidents", d)
        ]
    return d
