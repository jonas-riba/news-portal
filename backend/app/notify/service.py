"""Notification settings, the digest after each run, and test messages.

The digest covers the time window since the previous notification, so manual and scheduled runs never
repeat an item. The window only moves forward when at least one channel delivered (or there was nothing
to send), so a temporary outage of Teams/SMTP delays the digest instead of losing it.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from sqlalchemy.orm import Session

from app.config import Settings
from app.models import AppSetting, CollectionRun
from app.models.base import utcnow
from app.news.source_health import BROKEN_AFTER_DAYS, problem_sources
from app.news.text import is_web_url
from app.notify import channels, weekly
from app.notify.digest import Digest, build_digest
from app.services.maintenance import backup_problem
from app.services.weekly_report import build_report

log = logging.getLogger(__name__)

CONFIG_KEY = "notifications"
STATE_KEY = "notifications.state"
DEFAULTS: dict[str, Any] = {
    "teams": False,
    "email": False,
    "email_to": [],
    "portal_url": "",
    "news": True,
    "vulnerabilities": True,
    "tenant": True,
    "incidents": "dach",  # dach | all | off
    "weekly": False,  # weekly management summary
    "weekly_day": 0,  # 0 = Monday … 6 = Sunday (local time zone), sent after that day's first run
}
EMAIL_RE = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")


def load_config(db: Session) -> dict[str, Any]:
    row = db.get(AppSetting, CONFIG_KEY)
    return {**DEFAULTS, **(row.value if row and isinstance(row.value, dict) else {})}


def validate_config(cfg: dict[str, Any]) -> dict[str, Any]:
    out = {**DEFAULTS, **{k: v for k, v in cfg.items() if k in DEFAULTS}}
    for k in ("teams", "email", "news", "vulnerabilities", "tenant"):
        if not isinstance(out[k], bool):
            raise ValueError(f"{k} must be true or false")
    if not isinstance(out["weekly"], bool):
        raise ValueError("weekly must be true or false")
    if not isinstance(out["weekly_day"], int) or isinstance(out["weekly_day"], bool) or not 0 <= out["weekly_day"] <= 6:
        raise ValueError("weekly_day must be 0 (Monday) to 6 (Sunday)")
    if out["incidents"] not in ("dach", "all", "off"):
        raise ValueError("incidents must be dach, all or off")
    to = [str(x).strip() for x in out["email_to"] or [] if str(x).strip()]
    bad = [x for x in to if not EMAIL_RE.match(x)]
    if bad:
        raise ValueError(f"invalid email address: {bad[0]}")
    if len(to) > 10:
        raise ValueError("at most 10 email recipients")
    out["email_to"] = to
    url = str(out["portal_url"] or "").strip().rstrip("/")
    if url and not is_web_url(url):
        raise ValueError("portal URL must start with http:// or https://")
    out["portal_url"] = url
    return out


def save_config(db: Session, cfg: dict[str, Any], user_id: int | None) -> dict[str, Any]:
    cfg = validate_config(cfg)
    row = db.get(AppSetting, CONFIG_KEY)
    if row is None:
        db.add(AppSetting(key=CONFIG_KEY, value=cfg, updated_by=user_id))
    else:
        row.value, row.updated_by = cfg, user_id
    return cfg


def load_state(db: Session) -> dict[str, Any]:
    row = db.get(AppSetting, STATE_KEY)
    return dict(row.value) if row and isinstance(row.value, dict) else {}


def _save_state(db: Session, state: dict[str, Any]) -> None:
    row = db.get(AppSetting, STATE_KEY)
    if row is None:
        db.add(AppSetting(key=STATE_KEY, value=state))
    else:
        row.value = state


def available(settings: Settings) -> dict[str, bool]:
    """Which channels have their secrets configured (environment)."""
    return {
        "teams": settings.teams_webhook_url is not None,
        "email": bool(settings.smtp_host and settings.smtp_from),
    }


def active_channels(cfg: dict[str, Any], settings: Settings) -> list[str]:
    avail = available(settings)
    out = []
    if cfg["teams"] and avail["teams"]:
        out.append("teams")
    if cfg["email"] and avail["email"] and cfg["email_to"]:
        out.append("email")
    return out


def _deliver(
    settings: Settings, cfg: dict[str, Any], chans: list[str], d: Digest, problem: str | None
) -> dict[str, str]:
    results: dict[str, str] = {}
    for ch in chans:
        try:
            if ch == "teams":
                channels.send_teams(settings, channels.adaptive_card(d, cfg["portal_url"], problem))
            else:
                channels.send_email(
                    settings,
                    cfg["email_to"],
                    channels.subject(d),
                    channels.render_text(d, cfg["portal_url"], problem),
                    channels.render_html(d, cfg["portal_url"], problem),
                )
            results[ch] = "ok"
        except channels.DeliveryError as e:
            results[ch] = str(e)
            log.warning("notification delivery failed", extra={"channel": ch, "error": str(e)})
    return results


def _run_problem(run: CollectionRun | None) -> str | None:
    if run is None or run.status not in ("failed", "partial"):
        return None
    summary = (run.error_summary or "").splitlines()[0][:300] if run.error_summary else "see Collection History"
    return f"Collection run #{run.id} {run.status}: {summary}"


def sources_problem(db: Session) -> str | None:
    """Sources failing for days are no hiccup: name them (once a day, like every standing problem)."""
    broken = problem_sources(db)["broken"]
    if not broken:
        return None
    names = ", ".join(s.name for s in broken[:5]) + (f" and {len(broken) - 5} more" if len(broken) > 5 else "")
    return f"Sources failing for {BROKEN_AFTER_DAYS}+ days: {names} — the Sources page suggests what to do."


def _problem_key(problem: str) -> str:
    """Identity of a problem across runs: the run number changes, the problem does not."""
    return re.sub(r"#\d+", "#", problem)


def _fresh_problems(problems: list[str], state: dict[str, Any], today: str) -> list[str]:
    """Problems not yet reported today. With several runs a day, a standing problem (a failing source, an old
    backup) is reported once a day instead of after every run; a new or changed problem right away."""
    reported: dict[str, str] = state.get("problems_reported") or {}
    return [p for p in problems if reported.get(_problem_key(p)) != today]


def notify_after_run(db: Session, settings: Settings, run: CollectionRun | None = None, now: datetime | None = None):
    """Send the digest for the window since the last notification. Returns the recorded result or None."""
    cfg = load_config(db)
    chans = active_channels(cfg, settings)
    if not chans:
        return None
    now = now or utcnow()
    state = load_state(db)
    since = datetime.fromisoformat(state["window_end"]) if state.get("window_end") else now - timedelta(days=1)
    d = build_digest(db, since, now, cfg, settings.scheduler_timezone)
    today = now.astimezone(ZoneInfo(settings.scheduler_timezone)).date().isoformat()
    candidates = (_run_problem(run), backup_problem(db, settings), sources_problem(db))
    problems = _fresh_problems([p for p in candidates if p], state, today)
    problem = " · ".join(problems) or None
    result: dict[str, Any] = {
        "at": now.isoformat(),
        "since": since.isoformat(),
        "headline": d.headline(),
        "channels": {},
    }
    if d.empty and not problem:
        result["skipped"] = "nothing new"
        delivered = True
    else:
        result["channels"] = _deliver(settings, cfg, chans, d, problem)
        delivered = any(v == "ok" for v in result["channels"].values())
    if delivered:
        state["window_end"] = now.isoformat()
        if problems:
            # keep only today's entries, so the state cannot grow
            reported = {k: v for k, v in (state.get("problems_reported") or {}).items() if v == today}
            reported.update({_problem_key(p): today for p in problems})
            state["problems_reported"] = reported
    state["last"] = result
    _save_state(db, state)
    log.info("notification processed", extra={"headline": result["headline"], **result["channels"]})
    return result


def send_weekly(db: Session, settings: Settings, now: datetime | None = None) -> dict[str, str]:
    """Build the weekly summary for the last seven days and deliver it to every active channel."""
    cfg = load_config(db)
    chans = active_channels(cfg, settings)
    if not chans:
        return {}
    r = build_report(db, settings, now=now)
    results: dict[str, str] = {}
    for ch in chans:
        try:
            if ch == "teams":
                channels.send_teams(settings, weekly.adaptive_card(r, cfg["portal_url"]))
            else:
                channels.send_email(
                    settings,
                    cfg["email_to"],
                    weekly.subject(r),
                    weekly.render_text(r, cfg["portal_url"]),
                    weekly.render_html(r, cfg["portal_url"]),
                )
            results[ch] = "ok"
        except channels.DeliveryError as e:
            results[ch] = str(e)
            log.warning("weekly summary delivery failed", extra={"channel": ch, "error": str(e)})
    return results


def weekly_due(cfg: dict[str, Any], state: dict[str, Any], now: datetime, tz: str) -> str | None:
    """The ISO week key if the weekly summary should go out now (right weekday, not sent this week)."""
    if not cfg.get("weekly"):
        return None
    local = now.astimezone(ZoneInfo(tz))
    if local.weekday() != cfg.get("weekly_day", 0):
        return None
    year, week, _ = local.isocalendar()
    key = f"{year}-W{week:02d}"
    return None if state.get("weekly_sent") == key else key


def maybe_send_weekly(db: Session, settings: Settings, now: datetime | None = None) -> dict[str, Any] | None:
    cfg = load_config(db)
    if not active_channels(cfg, settings):
        return None
    now = now or utcnow()
    state = load_state(db)
    key = weekly_due(cfg, state, now, settings.scheduler_timezone)
    if key is None:
        return None
    results = send_weekly(db, settings, now)
    record = {"at": now.isoformat(), "week": key, "channels": results}
    if any(v == "ok" for v in results.values()):
        state["weekly_sent"] = key  # a failed delivery is retried after the next run that day
    state["weekly_last"] = record
    _save_state(db, state)
    return record


def preview(db: Session, now: datetime | None = None, tz: str = "UTC") -> Digest:
    now = now or utcnow()
    state = load_state(db)
    since = datetime.fromisoformat(state["window_end"]) if state.get("window_end") else now - timedelta(days=1)
    return build_digest(db, since, now, load_config(db), tz)


def send_test(db: Session, settings: Settings) -> dict[str, str]:
    """Send a short test message to every enabled and configured channel."""
    cfg = load_config(db)
    chans = active_channels(cfg, settings)
    if not chans:
        return {}
    now = utcnow()
    d = Digest(since=now, until=now)
    return _deliver(settings, cfg, chans, d, "Test message — notifications are set up correctly.")
