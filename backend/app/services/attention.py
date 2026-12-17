"""The "needs attention" list: one short, prioritised to-do list for the day, plus counts for the navigation.

Each item says what is wrong in plain words and links to the page (with filters) where it is handled.
Only things that need a person are listed; an empty list means "all clear".
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import exists, func, or_, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import (
    Article,
    ArticleState,
    CollectionRun,
    Incident,
    Product,
    ServiceComponent,
    ServiceProvider,
    Source,
    TenantItem,
    Vulnerability,
    VulnerabilityAssignment,
    VulnerabilityMatch,
    VulnerabilityTriage,
)
from app.models.base import utcnow
from app.news.source_health import BROKEN_AFTER_DAYS, QUIET_DAYS, problem_sources
from app.services.maintenance import backup_status
from app.vulns.rollouts import pending_rollout
from app.vulns.sla import due_date_expr, load_policy
from app.vulns.triage import HANDLED

DACH = ("CH", "DE", "AT")
LEVEL_ORDER = {"critical": 0, "warning": 1, "info": 2}
STALE_SLACK_HOURS = 6  # a run may take a while or be skipped once


def stale_run_hours(slots: list[tuple[int, int]]) -> int:
    """Hours without a successful run before warning: the longest gap between scheduled runs plus slack."""
    minutes = sorted(h * 60 + m for h, m in slots)
    gaps = [b - a for a, b in zip(minutes, minutes[1:], strict=False)] + [minutes[0] + 24 * 60 - minutes[-1]]
    return -(-max(gaps) // 60) + STALE_SLACK_HOURS


def _item(key: str, level: str, title: str, detail: str, count: int | None, href: str) -> dict[str, Any]:
    return {"key": key, "level": level, "title": title, "detail": detail, "count": count, "href": href}


def _n(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def attention(db: Session, settings: Settings, me: str | None = None, now: datetime | None = None) -> dict[str, Any]:
    """``me``: the owner name this browser uses (set in Settings) — for "assigned to you"."""
    now = now or utcnow()
    tz = settings.scheduler_timezone
    today = now.astimezone(ZoneInfo(tz)).date()
    items: list[dict[str, Any]] = []

    def vcount(*conds) -> int:
        return db.scalar(select(func.count()).select_from(Vulnerability).where(*conds)) or 0

    relevant = exists().where(
        VulnerabilityMatch.vulnerability_id == Vulnerability.id,
        VulnerabilityMatch.confidence.in_(("confirmed", "potential")),
    )
    untriaged = ~exists().where(VulnerabilityTriage.vulnerability_id == Vulnerability.id)
    actionable = ~exists().where(
        VulnerabilityTriage.vulnerability_id == Vulnerability.id, VulnerabilityTriage.status.in_(HANDLED)
    )

    # --- vulnerabilities ----------------------------------------------------------------------
    exploited_new = vcount(relevant, untriaged, Vulnerability.exploited.is_(True))
    if exploited_new:
        items.append(
            _item(
                "exploited",
                "critical",
                f"{_n(exploited_new, 'exploited vulnerability', 'exploited vulnerabilities')} not yet assessed",
                "Actively attacked and matched to your products — decide: patch, not affected or accept.",
                exploited_new,
                "/security?exploited=true&triage=open&sort=risk",
            )
        )
    policy = load_policy(db)
    overdue = due_soon = 0
    if policy["enabled"]:
        due = due_date_expr(policy, tz)
        overdue = vcount(relevant, actionable, due < today)
        due_soon = vcount(relevant, actionable, due >= today, due <= today + timedelta(days=7))
        if overdue:
            items.append(
                _item(
                    "overdue",
                    "critical",
                    f"{_n(overdue, 'vulnerability', 'vulnerabilities')} past the due date",
                    "Remediation deadline missed — patch or record a decision.",
                    overdue,
                    "/security?due=overdue&focus=all&sort=due",
                )
            )
        if due_soon:
            items.append(
                _item(
                    "due-soon",
                    "warning",
                    f"{_n(due_soon, 'vulnerability', 'vulnerabilities')} due within 7 days",
                    "Plan these into this week's patching.",
                    due_soon,
                    "/security?due=week&focus=all&sort=due",
                )
            )

    # assigned to the name this browser uses as owner, and not yet handled
    names = [" ".join(me.split()).lower()] if me and me.strip() else []
    mine = (
        vcount(
            relevant,
            actionable,
            exists().where(
                VulnerabilityAssignment.vulnerability_id == Vulnerability.id,
                func.lower(VulnerabilityAssignment.owner).in_(names),
            ),
        )
        if names
        else 0
    )
    if mine:
        items.append(
            _item(
                "mine",
                "info",
                f"{_n(mine, 'vulnerability', 'vulnerabilities')} assigned to you",
                "Still open or in progress.",
                mine,
                "/security?mine=true&focus=all&sort=due",
            )
        )

    # products without deployed versions keep their matches "potential"
    rows = db.execute(
        select(Product.id, func.count(VulnerabilityMatch.vulnerability_id))
        .join(VulnerabilityMatch, VulnerabilityMatch.product_id == Product.id)
        .where(
            Product.enabled.is_(True),
            Product.is_cloud_service.is_(False),
            func.cardinality(Product.deployed_versions) == 0,
            Product.update_window_days.is_(None),
            VulnerabilityMatch.confidence == "potential",
        )
        .group_by(Product.id)
    ).all()
    potential = sum(n for _, n in rows)
    swiss = f"{potential:,}".replace(",", "'")  # 6'569
    if potential:
        items.append(
            _item(
                "versions",
                "info",
                f"{swiss} potential matches on {_n(len(rows), 'product', 'products')} without versions",
                "Enter the versions you run, or mark auto-updated products as kept current.",
                len(rows),
                "/products",
            )
        )

    # --- Microsoft 365 tenant -------------------------------------------------------------------
    tenant_incidents = 0
    if settings.microsoft_configured:
        tenant_incidents = (
            db.scalar(
                select(func.count())
                .select_from(TenantItem)
                .where(TenantItem.kind == "issue", ~TenantItem.is_resolved, TenantItem.category == "incident")
            )
            or 0
        )
        if tenant_incidents:
            items.append(
                _item(
                    "tenant-incidents",
                    "critical",
                    _n(tenant_incidents, "M365 service incident", "M365 service incidents") + " active",
                    "Users may be affected — check scope and workarounds before tickets arrive.",
                    tenant_incidents,
                    "/tenant?active=true",
                )
            )
        action_soon = (
            db.scalar(
                select(func.count())
                .select_from(TenantItem)
                .where(
                    TenantItem.kind == "message",
                    TenantItem.action_required_by >= now,
                    TenantItem.action_required_by <= now + timedelta(days=14),
                )
            )
            or 0
        )
        if action_soon:
            items.append(
                _item(
                    "tenant-action",
                    "warning",
                    _n(action_soon, "Message center post", "Message center posts") + " with an action due in 14 days",
                    "Microsoft changes with a deadline for your tenant.",
                    action_soon,
                    "/tenant?kind=message&action=true&sort=action",
                )
            )

    # --- operations ----------------------------------------------------------------------------
    last_ok = db.scalar(
        select(func.max(CollectionRun.finished_at)).where(CollectionRun.status.in_(("succeeded", "partial")))
    )
    last_run = db.scalar(select(CollectionRun).order_by(CollectionRun.id.desc()).limit(1))
    stale_hours = stale_run_hours(settings.collection_slots)
    if last_run is not None and last_run.status in ("failed", "interrupted"):
        items.append(
            _item(
                "run-failed",
                "warning",
                "The last collection run failed",
                last_run.error_summary or "See Collection History for the failed steps.",
                None,
                "/collection",
            )
        )
    elif last_run is not None and (last_ok is None or last_ok < now - timedelta(hours=stale_hours)):
        items.append(
            _item(
                "run-stale",
                "warning",
                f"No successful collection in the last {stale_hours} hours",
                "Data may be out of date — check that the worker is online.",
                None,
                "/collection",
            )
        )
    bad = problem_sources(db, now)
    if bad["broken"]:
        names = ", ".join(x.name for x in bad["broken"][:3]) + (" …" if len(bad["broken"]) > 3 else "")
        items.append(
            _item(
                "sources-broken",
                "warning",
                f"{_n(len(bad['broken']), 'source', 'sources')} failing for {BROKEN_AFTER_DAYS}+ days",
                f"{names} — probably moved or gone; the Sources page suggests what to do.",
                len(bad["broken"]),
                "/sources?health=problem",
            )
        )
    failing = (
        db.scalar(
            select(func.count()).select_from(Source).where(Source.enabled.is_(True), Source.last_error.is_not(None))
        )
        or 0
    ) - len(bad["broken"])
    if failing > 0:
        items.append(
            _item(
                "sources",
                "info",
                f"{_n(failing, 'source', 'sources')} could not be collected",
                "Usually temporary; it is retried on the next run.",
                failing,
                "/sources",
            )
        )
    if bad["quiet"]:
        items.append(
            _item(
                "sources-quiet",
                "info",
                f"{_n(len(bad['quiet']), 'source', 'sources')} with nothing new for {QUIET_DAYS}+ days",
                "The feed may be abandoned or moved.",
                len(bad["quiet"]),
                "/sources?health=problem",
            )
        )
    pending = pending_rollout(db, now)
    if pending:
        missing = pending["missing"]
        items.append(
            _item(
                "rollout",
                "warning",
                f"Patch Tuesday {pending['release']}: {missing} of {_n(pending['products'], 'product', 'products')}"
                " not rolled out",
                "Tick off each product on the Patch Tuesday page once the update is deployed.",
                missing,
                f"/patch-tuesday?release={pending['release']}",
            )
        )
    backup = backup_status(db, settings, now)
    if backup.get("recorded") and backup.get("stale"):
        items.append(
            _item(
                "backup",
                "warning",
                "The last database backup is too old",
                f"Older than {settings.backup_max_age_hours} hours — check the backup cron job.",
                None,
                "/settings",
            )
        )

    # --- reading -------------------------------------------------------------------------------
    unread_cond = or_(ArticleState.is_read.is_(None), ArticleState.is_read.is_(False))
    important_unread = (
        db.scalar(
            select(func.count())
            .select_from(Article)
            .outerjoin(ArticleState, ArticleState.article_id == Article.id)
            .where(
                unread_cond,
                Article.importance.in_(("critical", "high")),
                func.coalesce(Article.published_at, Article.collected_at) >= now - timedelta(days=30),
            )
        )
        or 0
    )
    if important_unread:
        items.append(
            _item(
                "news",
                "info",
                f"{_n(important_unread, 'important article', 'important articles')} unread",
                "Critical and high-importance Microsoft news from the last 30 days.",
                important_unread,
                "/news?importance=critical&importance=high&status=unread&range=30d",
            )
        )
    dach = (
        db.scalar(
            select(func.count())
            .select_from(Incident)
            .where(
                Incident.country.in_(DACH),
                Incident.disclosed_at >= now - timedelta(days=7),
                Incident.duplicate_of_id.is_(None),
            )
        )
        or 0
    )
    if dach:
        items.append(
            _item(
                "dach",
                "info",
                f"{_n(dach, 'cyberattack', 'cyberattacks')} in Switzerland, Germany or Austria this week",
                "Check whether partners or suppliers are affected.",
                dach,
                "/cyberattacks?dach=true&range=7d",
            )
        )

    # --- outside services (public status pages) ----------------------------------------------------
    outages = db.execute(
        select(ServiceProvider.name, ServiceComponent.name, ServiceComponent.status)
        .join(ServiceProvider, ServiceProvider.key == ServiceComponent.provider_key)
        .where(
            ServiceComponent.retired.is_(False),
            ServiceComponent.status.in_(("partial_outage", "major_outage")),
            ServiceComponent.last_checked_at >= now - timedelta(hours=1),
        )
        .order_by(ServiceProvider.name, ServiceComponent.position)
    ).all()
    if outages:
        names = ", ".join(f"{p} {c}" if c.lower() != p.lower() else p for p, c, _ in outages[:4])
        items.append(
            _item(
                "services",
                "critical" if any(st == "major_outage" for *_, st in outages) else "warning",
                f"{_n(len(outages), 'service has', 'services have')} an outage",
                names + (" …" if len(outages) > 4 else "") + " — from the providers' public status pages.",
                len(outages),
                "/service-status",
            )
        )

    items.sort(key=lambda i: LEVEL_ORDER[i["level"]])
    return {
        "items": items,
        # small numbers next to the navigation entries — only things that need action
        "badges": {
            "security": exploited_new + overdue,
            "tenant": tenant_incidents,
            "news": important_unread,
            "services": len(outages),
        },
        # the navigation hides the tenant page while no tenant is connected
        "tenant_configured": settings.microsoft_configured,
    }
