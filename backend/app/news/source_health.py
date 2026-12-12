"""Source health: tell a temporary hiccup from a source that is gone.

ok        collected, and something new arrived in the last QUIET_DAYS
failing   the last attempt failed, for less than BROKEN_AFTER_DAYS — usually heals by itself
broken    failing for BROKEN_AFTER_DAYS or more — the feed moved, blocks us or the site is gone
quiet     collects without error, but nothing new for QUIET_DAYS — the feed may be abandoned or moved
pending   never collected yet
disabled  switched off

Broken and quiet sources come with advice derived from the error, and appear in "Needs attention"
(broken ones also once a day in the digest).
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, union_all
from sqlalchemy.orm import Session

from app.models import Article, Incident, Source
from app.models.base import utcnow

BROKEN_AFTER_DAYS = 3
QUIET_DAYS = 60


def newest_items(db: Session) -> dict[int, datetime]:
    """source_id → when the newest stored item of that source was collected."""
    rows = union_all(
        select(Article.source_id.label("sid"), func.max(Article.collected_at).label("at")).group_by(Article.source_id),
        select(Incident.source_id.label("sid"), func.max(Incident.collected_at).label("at")).group_by(
            Incident.source_id
        ),
    ).subquery()
    return dict(db.execute(select(rows.c.sid, func.max(rows.c.at)).group_by(rows.c.sid)).all())


def advice_for(error: str) -> str:
    e = error.lower()
    if re.search(r"\bhttp (404|410)\b", e):
        return (
            "The address no longer exists — the feed has probably moved. Look for the new feed address on the "
            "site and update the URL, or disable the source."
        )
    if re.search(r"\bhttp (401|403|429)\b", e):
        return "The site refuses automated access. Disable the source or look for another feed of the same site."
    if re.search(r"\bhttp 5\d\d\b", e):
        return "The site has had server errors for days. If it does not recover, disable the source."
    if any(w in e for w in ("name or service not known", "getaddrinfo", "nodename", "name resolution", "dns")):
        return "The host name no longer resolves — the site may be gone. Disable or replace the source."
    if any(w in e for w in ("timeout", "timed out", "connecterror", "connection refused", "connection reset")):
        return "The site does not answer. Check the address in a browser; disable the source if it stays down."
    if any(w in e for w in ("certificate", "ssl", "tls")):
        return "The site's certificate is not accepted. Check the address (https) or disable the source."
    if any(w in e for w in ("parse", "xml", "feed", "json", "no entries", "not a", "layout", "no dated items")):
        return (
            "The page answers but is no longer a readable feed — the format or address changed. Update the URL "
            "or disable the source."
        )
    return "Check the address in a browser. Update the URL if the feed moved, otherwise disable the source."


def source_health(s: Source, newest: datetime | None, now: datetime | None = None) -> dict[str, Any]:
    now = now or utcnow()
    if not s.enabled:
        return {"state": "disabled", "days": None, "advice": None}
    if s.last_error:
        since = s.last_success_at or s.created_at
        days = (now - since).days if since else 0
        if days >= BROKEN_AFTER_DAYS:
            return {"state": "broken", "days": days, "advice": advice_for(s.last_error)}
        return {"state": "failing", "days": days, "advice": "Usually temporary; it is retried on the next run."}
    if s.last_success_at is None:
        return {"state": "pending", "days": None, "advice": None}
    reference = newest or s.created_at
    if reference and now - reference >= timedelta(days=QUIET_DAYS):
        days = (now - reference).days
        return {
            "state": "quiet",
            "days": days,
            "advice": f"Collected without errors, but nothing new for {days} days. The feed may be abandoned "
            "or moved — check the site, update the URL or disable the source.",
        }
    return {"state": "ok", "days": None, "advice": None}


def problem_sources(db: Session, now: datetime | None = None) -> dict[str, list[Source]]:
    """Enabled sources that are broken or quiet."""
    newest = newest_items(db)
    out: dict[str, list[Source]] = {"broken": [], "quiet": []}
    for s in db.scalars(select(Source).where(Source.enabled.is_(True)).order_by(Source.name)).all():
        state = source_health(s, newest.get(s.id), now)["state"]
        if state in out:
            out[state].append(s)
    return out
