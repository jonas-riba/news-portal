"""Weekly management summary: what changed in the last seven days and where the risk stands now.

Used by the printable report page (/report) and the optional weekly message to Teams / email.
Only counts and names that are already in the portal — nothing is estimated.
"""

from __future__ import annotations

from collections import Counter
from datetime import date, datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import (
    Article,
    CollectionRun,
    Incident,
    MetricSnapshot,
    Product,
    Source,
    TenantItem,
    Vulnerability,
    VulnerabilityMatch,
    VulnerabilityTriage,
)
from app.models.base import utcnow
from app.services.maintenance import backup_status
from app.services.trends import DACH, _actionable, _relevant, current_values
from app.vulns.epss import HIGH_EPSS
from app.vulns.sla import due_date_expr, first_relevant_at, load_policy
from app.vulns.triage import HANDLED

SEVERITY_RANK = case(
    {"critical": 5, "high": 4, "medium": 3, "low": 2, "none": 1}, value=Vulnerability.severity, else_=0
)
TOP = 10


MAX_REPORT_DAYS = 366


def period(end: date, start: date | None = None) -> tuple[date, date]:
    """`start`..`end` inclusive; without `start` the seven days ending with `end`."""
    if start is None:
        return end - timedelta(days=6), end
    if start > end:
        raise ValueError("The start date must not be after the end date.")
    if (end - start).days + 1 > MAX_REPORT_DAYS:
        raise ValueError(f"A report may cover at most {MAX_REPORT_DAYS} days.")
    return start, end


def build_report(
    db: Session,
    settings: Settings,
    end: date | None = None,
    now: datetime | None = None,
    start: date | None = None,
) -> dict[str, Any]:
    """Summary of `start`..`end` (default: the seven days ending today / `end`)."""
    now = now or utcnow()
    tz = settings.scheduler_timezone
    zone = ZoneInfo(tz)
    end = end or now.astimezone(zone).date()
    start, end = period(end, start)
    t0 = datetime.combine(start, time.min, zone)
    t1 = datetime.combine(end + timedelta(days=1), time.min, zone)
    is_current = end >= now.astimezone(zone).date()

    rel, act = _relevant(), _actionable()
    policy = load_policy(db)
    due = due_date_expr(policy, tz)
    today = now.astimezone(zone).date()

    # --- vulnerabilities ---------------------------------------------------------------------------
    first_rel = first_relevant_at()
    new_rows = db.execute(
        select(Vulnerability.severity, Vulnerability.exploited).where(rel, first_rel >= t0, first_rel < t1)
    ).all()
    new_by_sev = Counter(s for s, _ in new_rows)
    decided = Counter(
        db.scalars(
            select(VulnerabilityTriage.status).where(
                VulnerabilityTriage.status.in_(HANDLED),
                VulnerabilityTriage.updated_at >= t0,
                VulnerabilityTriage.updated_at < t1,
            )
        ).all()
    )
    now_values = current_values(db, tz, now) if is_current else None
    snap_end = db.get(MetricSnapshot, end)
    end_values = now_values or (snap_end.values if snap_end else None)
    snap_before = db.scalar(
        select(MetricSnapshot).where(MetricSnapshot.day < start).order_by(MetricSnapshot.day.desc()).limit(1)
    )
    top_rows = db.execute(
        select(Vulnerability, due.label("due"))
        .where(rel, act)
        .order_by(
            Vulnerability.exploited.desc(),
            (func.coalesce(Vulnerability.epss_score, 0) >= HIGH_EPSS).desc(),
            SEVERITY_RANK.desc(),
            Vulnerability.epss_score.desc().nulls_last(),
            Vulnerability.cvss_score.desc().nulls_last(),
        )
        .limit(TOP)
    ).all()
    ids = [v.id for v, _ in top_rows]
    names: dict[int, list[str]] = {}
    for vid, name in db.execute(
        select(VulnerabilityMatch.vulnerability_id, Product.name)
        .join(Product, Product.id == VulnerabilityMatch.product_id)
        .where(
            VulnerabilityMatch.vulnerability_id.in_(ids), VulnerabilityMatch.confidence.in_(("confirmed", "potential"))
        )
        .order_by(Product.name)
    ).all():
        names.setdefault(vid, []).append(name)
    triage = dict(
        db.execute(
            select(VulnerabilityTriage.vulnerability_id, VulnerabilityTriage.status).where(
                VulnerabilityTriage.vulnerability_id.in_(ids)
            )
        ).all()
    )
    due_7d = (
        db.scalar(
            select(func.count())
            .select_from(Vulnerability)
            .where(rel, act, due >= today, due <= today + timedelta(days=7))
        )
        if policy["enabled"] and is_current
        else None
    )
    vulns = {
        "new_relevant": len(new_rows),
        "new_by_severity": dict(new_by_sev),
        "new_exploited": sum(1 for _, e in new_rows if e),
        "decided": {k: decided.get(k, 0) for k in HANDLED},
        "now": end_values,
        "before": snap_before.values if snap_before else None,
        "before_day": snap_before.day.isoformat() if snap_before else None,
        "due_7d": due_7d,
        "top_open": [
            {
                "cve_id": v.cve_id,
                "title": v.title,
                "severity": v.severity,
                "cvss_score": v.cvss_score,
                "exploited": v.exploited,
                "is_kev": v.is_kev,
                "epss_score": v.epss_score,
                "due_date": d.isoformat() if d else None,
                "triage": triage.get(v.id, "open"),
                "products": names.get(v.id, []),
            }
            for v, d in top_rows
        ]
        if is_current
        else [],
    }

    # --- latest Microsoft release published up to the end of the period ------------------------------
    patch = None
    first_published = func.min(Vulnerability.source_data["msrc"]["published"].astext)
    latest = db.execute(
        select(Vulnerability.msrc_release, first_published)
        .where(Vulnerability.msrc_release.is_not(None))
        .group_by(Vulnerability.msrc_release)
        # ISO timestamps compare correctly as text; a past report shows the release current back then
        .having(first_published < (end + timedelta(days=1)).isoformat())
        .order_by(first_published.desc())
        .limit(1)
    ).first()
    if latest:
        rows = db.execute(
            select(Vulnerability.id, Vulnerability.exploited, VulnerabilityTriage.status)
            .outerjoin(VulnerabilityTriage, VulnerabilityTriage.vulnerability_id == Vulnerability.id)
            .where(Vulnerability.msrc_release == latest[0], rel)
        ).all()
        patch = {
            "release": latest[0],
            "relevant": len(rows),
            "exploited": sum(1 for r in rows if r.exploited),
            "handled": sum(1 for r in rows if r.status in HANDLED),
            "in_progress": sum(1 for r in rows if r.status == "in_progress"),
        }

    # --- cyberattacks ----------------------------------------------------------------------------------
    inc_rows = (
        db.execute(
            select(Incident)
            .where(Incident.disclosed_at >= t0, Incident.disclosed_at < t1, Incident.duplicate_of_id.is_(None))
            .order_by(Incident.disclosed_at.desc())
        )
        .scalars()
        .all()
    )
    dach = [i for i in inc_rows if i.country in DACH]
    incidents = {
        "total": len(inc_rows),
        "ransomware": sum(1 for i in inc_rows if i.kind == "ransomware"),
        "breaches": sum(1 for i in inc_rows if i.kind == "breach"),
        "dach": len(dach),
        "dach_list": [
            {
                "title": i.organisation or i.title,
                "country": i.country,
                "kind": i.kind,
                "verification": i.verification,
                "disclosed_at": i.disclosed_at,
                "url": i.url,
            }
            for i in dach[:8]
        ],
    }

    # --- tenant ----------------------------------------------------------------------------------------
    tenant = None
    if db.scalar(select(TenantItem.id).limit(1)) is not None:
        new_issues = db.scalars(
            select(TenantItem).where(
                TenantItem.kind == "issue",
                TenantItem.category == "incident",
                TenantItem.first_seen_at >= t0,
                TenantItem.first_seen_at < t1,
            )
        ).all()
        action = db.scalars(
            select(TenantItem)
            .where(
                TenantItem.kind == "message",
                TenantItem.action_required_by >= now,
                TenantItem.action_required_by <= now + timedelta(days=30),
            )
            .order_by(TenantItem.action_required_by)
            .limit(8)
        ).all()
        tenant = {
            "new_incidents": len(new_issues),
            "active_incidents": db.scalar(
                select(func.count())
                .select_from(TenantItem)
                .where(TenantItem.kind == "issue", TenantItem.category == "incident", ~TenantItem.is_resolved)
            )
            or 0,
            "major_changes": db.scalar(
                select(func.count())
                .select_from(TenantItem)
                .where(
                    TenantItem.kind == "message",
                    TenantItem.is_major_change.is_(True),
                    TenantItem.first_seen_at >= t0,
                    TenantItem.first_seen_at < t1,
                )
            )
            or 0,
            "action_required": [
                {"external_id": t.external_id, "title": t.title, "action_required_by": t.action_required_by}
                for t in action
            ],
        }

    # --- news ------------------------------------------------------------------------------------------
    when = func.coalesce(Article.published_at, Article.collected_at)
    news_rows = db.execute(
        select(Article, Source.name)
        .join(Source, Source.id == Article.source_id)
        .where(Article.importance.in_(("critical", "high")), when >= t0, when < t1)
        .order_by(case({"critical": 0, "high": 1}, value=Article.importance), when.desc())
        .limit(8)
    ).all()
    news = [
        {
            "title": a.title,
            "url": a.url,
            "source": s,
            "importance": a.importance,
            "summary": a.summary,
            "ai_summary": a.ai_summary,
        }
        for a, s in news_rows
    ]

    # --- operations ------------------------------------------------------------------------------------
    runs = Counter(
        db.scalars(
            select(CollectionRun.status).where(CollectionRun.queued_at >= t0, CollectionRun.queued_at < t1)
        ).all()
    )
    ops = {
        "runs": sum(runs.values()),
        "failed": runs.get("failed", 0) + runs.get("interrupted", 0),
        "partial": runs.get("partial", 0),
        "backup": backup_status(db, settings, now),
    }

    report = {
        "from": start.isoformat(),
        "to": end.isoformat(),
        "days": (end - start).days + 1,
        "generated_at": now,
        "current": is_current,
        "sla_enabled": bool(policy["enabled"]),
        "vulnerabilities": vulns,
        "patch_tuesday": patch,
        "incidents": incidents,
        "tenant": tenant,
        "news": news,
        "operations": ops,
    }
    report["highlights"] = highlights(report)
    return report


def _plural(n: int, one: str, many: str | None = None) -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def highlights(r: dict[str, Any]) -> list[str]:
    """Plain-language key points for management, most important first."""
    out: list[str] = []
    v = r["vulnerabilities"]
    now, before = v["now"], v["before"]
    if now:
        line = f"{_plural(now['open'], 'vulnerability', 'vulnerabilities')} affecting your products are open"
        if before and "open" in before:
            diff = now["open"] - before["open"]
            line += (
                f" ({'+' if diff > 0 else ''}{diff} since {v['before_day']})"
                if diff
                else f" (unchanged since {v['before_day']})"
            )
        out.append(line + ".")
        if now.get("exploited_open"):
            out.append(
                f"{_plural(now['exploited_open'], 'open vulnerability', 'open vulnerabilities')} "
                f"{'is' if now['exploited_open'] == 1 else 'are'} actively exploited — patch first."
            )
        if now.get("overdue"):
            out.append(f"{_plural(now['overdue'], 'vulnerability', 'vulnerabilities')} past the remediation due date.")
    out.append(
        f"{_plural(v['new_relevant'], 'new vulnerability', 'new vulnerabilities')} matched your products "
        + ("this week" if r.get("days", 7) == 7 else "in this period")
        + (f", {v['new_exploited']} of them exploited." if v["new_exploited"] else ".")
    )
    decided = sum(v["decided"].values())
    if decided:
        out.append(
            f"{_plural(decided, 'vulnerability', 'vulnerabilities')} closed (patched, not affected or risk accepted)."
        )
    p = r["patch_tuesday"]
    if p and p["relevant"]:
        out.append(f"Patch Tuesday {p['release']}: {p['handled']} of {p['relevant']} relevant CVEs handled.")
    i = r["incidents"]
    if i["dach"]:
        out.append(f"{_plural(i['dach'], 'cyberattack')} on organisations in Switzerland, Germany or Austria reported.")
    t = r["tenant"]
    if t:
        if t["active_incidents"]:
            out.append(f"{_plural(t['active_incidents'], 'Microsoft 365 service incident')} still active.")
        if t["action_required"]:
            out.append(f"{_plural(len(t['action_required']), 'Message center post')} need action within 30 days.")
    o = r["operations"]
    if o["failed"]:
        out.append(f"{_plural(o['failed'], 'collection run')} failed — see Collection History.")
    b = o["backup"]
    if b.get("recorded") and b.get("stale"):
        out.append("The last database backup is older than expected — check the backup job.")
    return out
