"""What is worth telling the administrator since the last notification.

- News: articles first collected in the window with importance high or critical (published in the
  last 14 days, so the backfill of a newly added source does not flood the digest).
- Vulnerabilities: CVEs matched to the inventory (confirmed / potential), not yet decided as patched /
  not affected / risk accepted, that are exploited, in CISA KEV or critical — and that are new in the
  window: newly matched, or became exploited / KEV / more severe.
- Overdue: open / in-progress CVEs whose remediation due date (app/vulns/sla.py) passed during the
  window — each CVE is reported once, on the day it becomes overdue.
- Cyberattacks: entries collected in the window, DACH only by default (or all, or none).
- Microsoft 365 tenant (when connected): new unresolved service incidents, and new Message center posts
  that are major changes, require action or have high/critical severity.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import and_, exists, func, or_, select
from sqlalchemy.dialects.postgresql import array
from sqlalchemy.orm import Session

from app.models import (
    Article,
    Incident,
    Source,
    TenantItem,
    Vulnerability,
    VulnerabilityHistory,
    VulnerabilityMatch,
    VulnerabilityTriage,
)
from app.vulns.sla import due_date_expr, load_policy
from app.vulns.triage import HANDLED

DACH = ("CH", "DE", "AT")
LIMIT = 15


@dataclass
class Digest:
    since: datetime
    until: datetime
    news: list[dict[str, Any]] = field(default_factory=list)
    vulnerabilities: list[dict[str, Any]] = field(default_factory=list)
    overdue: list[dict[str, Any]] = field(default_factory=list)
    tenant: list[dict[str, Any]] = field(default_factory=list)
    incidents: list[dict[str, Any]] = field(default_factory=list)
    more: dict[str, int] = field(default_factory=dict)  # items beyond LIMIT per section

    @property
    def empty(self) -> bool:
        return not (self.news or self.vulnerabilities or self.overdue or self.tenant or self.incidents)

    def headline(self) -> str:
        parts = []
        if self.vulnerabilities:
            n = len(self.vulnerabilities) + self.more.get("vulnerabilities", 0)
            parts.append(f"{n} vulnerabilit{'y' if n == 1 else 'ies'} to review")
        if self.overdue:
            n = len(self.overdue) + self.more.get("overdue", 0)
            parts.append(f"{n} overdue")
        if self.tenant:
            n = len(self.tenant) + self.more.get("tenant", 0)
            parts.append(f"{n} tenant notice{'s' if n != 1 else ''}")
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


def build_digest(db: Session, since: datetime, until: datetime, cfg: dict[str, Any], tz: str = "UTC") -> Digest:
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

        policy = load_policy(db)
        if policy["enabled"]:
            zone = ZoneInfo(tz)
            first_day, last_day = since.astimezone(zone).date(), until.astimezone(zone).date()
            due = due_date_expr(policy, tz)
            rows = db.execute(
                select(Vulnerability, due.label("due"))
                .where(relevant, ~decided, due >= first_day, due < last_day)
                .order_by(due, Vulnerability.cvss_score.desc().nulls_last())
            ).all()
            listed = {v["cve_id"] for v in d.vulnerabilities}
            d.overdue = [
                {
                    "cve_id": v.cve_id,
                    "title": v.title,
                    "severity": v.severity,
                    "due_date": due_day.isoformat(),
                }
                for v, due_day in _limited([r for r in rows if r[0].cve_id not in listed], "overdue", d)
            ]

    if cfg.get("tenant", True):
        new_in_window = and_(TenantItem.first_seen_at >= since, TenantItem.first_seen_at < until)
        rows = db.scalars(
            select(TenantItem)
            .where(
                new_in_window,
                or_(
                    and_(TenantItem.kind == "issue", TenantItem.category == "incident", ~TenantItem.is_resolved),
                    and_(
                        TenantItem.kind == "message",
                        or_(
                            TenantItem.is_major_change.is_(True),
                            TenantItem.action_required_by.is_not(None),
                            TenantItem.severity.in_(("high", "critical")),
                        ),
                    ),
                ),
            )
            .order_by(TenantItem.kind, TenantItem.action_required_by.asc().nulls_last(), TenantItem.id)
        ).all()
        d.tenant = [
            {
                "id": t.id,
                "kind": t.kind,
                "external_id": t.external_id,
                "title": t.title,
                "services": list(t.services or []),
                "status": t.status,
                "is_major_change": t.is_major_change,
                "action_required_by": t.action_required_by.date().isoformat() if t.action_required_by else None,
                "severity": t.severity,
            }
            for t in _limited(list(rows), "tenant", d)
        ]

    scope = cfg.get("incidents", "dach")
    if scope in ("dach", "all"):
        conds = [
            Incident.duplicate_of_id.is_(None),  # one entry per incident, not per source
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
