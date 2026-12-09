"""Remediation due dates (SLA) for vulnerabilities that affect the inventory.

Due date = the day the CVE first matched one of your products (confirmed or potential)
           + the days configured for its class:
             exploited (KEV or Microsoft "Exploited: Yes") → `exploited` days
             otherwise by severity → `critical` / `high` / `medium` / `low` days (unknown counts as medium)
           If `use_kev_due_date` is on and CISA set a due date for the CVE, the earlier of both applies.

Due dates only matter while a CVE is open or in progress; patched / not affected / risk accepted
CVEs have none. The policy is stored in app_settings["sla"] and edited on the Settings page.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy import Date, case, cast, func, literal_column, select
from sqlalchemy.orm import Session
from sqlalchemy.sql.elements import ColumnElement

from app.models import AppSetting, Vulnerability, VulnerabilityMatch

KEY = "sla"
DEFAULTS: dict[str, Any] = {
    "enabled": True,
    "exploited": 7,
    "critical": 14,
    "high": 30,
    "medium": 90,
    "low": 180,
    "use_kev_due_date": True,
}
DAY_KEYS = ("exploited", "critical", "high", "medium", "low")


def load_policy(db: Session) -> dict[str, Any]:
    row = db.get(AppSetting, KEY)
    return {**DEFAULTS, **(row.value if row and isinstance(row.value, dict) else {})}


def validate_policy(data: dict[str, Any]) -> dict[str, Any]:
    out = {**DEFAULTS, **{k: v for k, v in data.items() if k in DEFAULTS}}
    for k in ("enabled", "use_kev_due_date"):
        if not isinstance(out[k], bool):
            raise ValueError(f"{k} must be true or false")
    for k in DAY_KEYS:
        v = out[k]
        if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 730:
            raise ValueError(f"{k}: days must be a whole number between 1 and 730")
    return out


def save_policy(db: Session, data: dict[str, Any], user_id: int | None) -> dict[str, Any]:
    policy = validate_policy(data)
    row = db.get(AppSetting, KEY)
    if row is None:
        db.add(AppSetting(key=KEY, value=policy, updated_by=user_id))
    else:
        row.value, row.updated_by = policy, user_id
    return policy


def first_relevant_at() -> ColumnElement:
    """When the CVE first matched a product as confirmed or potential (NULL if it does not)."""
    return (
        select(func.min(VulnerabilityMatch.first_matched_at))
        .where(
            VulnerabilityMatch.vulnerability_id == Vulnerability.id,
            VulnerabilityMatch.confidence.in_(("confirmed", "potential")),
        )
        .correlate(Vulnerability)
        .scalar_subquery()
    )


def due_date_expr(policy: dict[str, Any], tz: str) -> ColumnElement:
    """SQL expression for the due date (a DATE in the portal's time zone), NULL when SLAs are off."""
    if not policy.get("enabled", True):
        return cast(None, Date)
    days = case(
        (Vulnerability.exploited.is_(True), policy["exploited"]),
        (Vulnerability.severity == "critical", policy["critical"]),
        (Vulnerability.severity == "high", policy["high"]),
        (Vulnerability.severity == "low", policy["low"]),
        (Vulnerability.severity == "none", policy["low"]),
        else_=policy["medium"],
    )
    start = first_relevant_at()
    # Local date via the zone's current UTC offset (PostgreSQL builds without time zone data would
    # reject zone names; an hour of DST difference never matters for a day-granular deadline).
    offset = int((datetime.now(ZoneInfo(tz)).utcoffset() or timedelta(0)).total_seconds())
    local = func.timezone(literal_column(f"interval '{offset} seconds'"), start)
    due = cast(local + days * literal_column("interval '1 day'"), Date)
    if policy.get("use_kev_due_date", True):
        # LEAST ignores NULL — so guard: no relevant match → no due date at all.
        due = case((start.is_(None), cast(None, Date)), else_=func.least(due, Vulnerability.kev_due_date))
    return due


def due_label(due: date | None, today: date) -> str | None:
    if due is None:
        return None
    delta = (due - today).days
    if delta < 0:
        return f"overdue by {-delta} day{'s' if delta != -1 else ''}"
    if delta == 0:
        return "due today"
    return f"due in {delta} day{'s' if delta != 1 else ''}"
