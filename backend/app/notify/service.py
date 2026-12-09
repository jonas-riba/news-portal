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

from sqlalchemy.orm import Session

from app.config import Settings
from app.models import AppSetting, CollectionRun
from app.models.base import utcnow
from app.news.text import is_web_url
from app.notify import channels
from app.notify.digest import Digest, build_digest
from app.services.maintenance import backup_problem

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
    problem = " · ".join(p for p in (_run_problem(run), backup_problem(db, settings)) if p) or None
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
    state["last"] = result
    _save_state(db, state)
    log.info("notification processed", extra={"headline": result["headline"], **result["channels"]})
    return result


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
