"""Talk to the host-side updater (standalone VM only; see scripts/self-update.sh, docs/deployment-standalone.md).

The web container never runs Docker or git itself. It shares one folder with the host:

    <updater_dir>/requests/   writable by the portal: it drops update.request or check.request here
    <updater_dir>/status/     written by the host (read-only for the portal):
        state        idle | checking | updating
        info         key=value lines (checked_at, check_error, started_at, finished_at, result, from, to, message)
        current      the deployed commit:   <sha> US <subject> US <ISO date>
        pending      commits on origin/main not deployed yet, one per line in the same format
        update.log   output of the last update

A systemd path unit on the host notices the request file and runs the update as root. The request file has no
content the host reads: its name is the whole message, so nothing the web side writes can reach a shell.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.models.base import utcnow

US = "\x1f"
ACTIONS = ("update", "check")
STATES = ("idle", "checking", "updating")
LOG_TAIL_BYTES = 64 * 1024
_SHA = re.compile(r"^[0-9a-f]{7,40}$")
# The host refreshes the check every 30 minutes (systemd timer); much older means the updater is not running.
STALE_AFTER = timedelta(hours=2)


class UpdaterUnavailable(Exception):
    pass


def _read(path: Path, limit: int = 256 * 1024) -> str | None:
    try:
        with path.open("rb") as f:
            return f.read(limit).decode("utf-8", errors="replace")
    except OSError:
        return None


def _tail(path: Path, limit: int = LOG_TAIL_BYTES) -> str | None:
    try:
        with path.open("rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - limit))
            data = f.read().decode("utf-8", errors="replace")
    except OSError:
        return None
    return data if size <= limit else "…\n" + data.split("\n", 1)[-1]


def _time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        t = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def parse_commit(line: str) -> dict[str, object] | None:
    parts = line.rstrip("\r\n").split(US)
    if len(parts) < 3 or not _SHA.match(parts[0]):
        return None
    return {"sha": parts[0], "subject": parts[1][:300], "date": _time(parts[2])}


def parse_info(text: str | None) -> dict[str, str]:
    info: dict[str, str] = {}
    for line in (text or "").splitlines():
        key, sep, value = line.partition("=")
        if sep and re.fullmatch(r"[a-z_]{1,40}", key):
            info[key] = value.strip()[:1000]
    return info


def _dirs(base: Path | None) -> tuple[Path, Path]:
    if base is None:
        raise UpdaterUnavailable("The updater is not set up (standalone VM only — see docs/deployment-standalone.md)")
    return base / "requests", base / "status"


def updater_status(base: Path | None) -> dict[str, object]:
    if base is None:
        return {"configured": False}
    requests, status = _dirs(base)
    info = parse_info(_read(status / "info"))
    state = (_read(status / "state", 64) or "").strip()
    current = parse_commit(_read(status / "current", 4096) or "")
    pending = [c for line in (_read(status / "pending") or "").splitlines() if (c := parse_commit(line))]
    checked_at = _time(info.get("checked_at"))
    now = utcnow()
    return {
        "configured": True,
        # The folder is mounted but the host side never wrote to it: install-updater.sh did not run (yet).
        "installed": bool(info or current),
        "state": state if state in STATES else "idle",
        "requested": [a for a in ACTIONS if (requests / f"{a}.request").exists()],
        "checked_at": checked_at,
        "check_stale": checked_at is None or now - checked_at > STALE_AFTER,
        "check_error": info.get("check_error") or None,
        "branch": info.get("branch") or "main",
        "current": current,
        "pending": pending[:100],
        "pending_count": len(pending),
        "last_update": {
            "started_at": _time(info.get("started_at")),
            "finished_at": _time(info.get("finished_at")),
            "result": info.get("result") or None,
            "from": info.get("from") if _SHA.match(info.get("from", "")) else None,
            "to": info.get("to") if _SHA.match(info.get("to", "")) else None,
            "message": info.get("message") or None,
        }
        if info.get("started_at")
        else None,
        "log": _tail(status / "update.log"),
    }


def request(base: Path | None, action: str) -> None:
    """Leave a request for the host. Raises UpdaterUnavailable or ValueError (already busy)."""
    if action not in ACTIONS:
        raise ValueError(f"unknown action {action}")
    requests, _ = _dirs(base)
    st = updater_status(base)
    if not requests.is_dir() or not st["installed"]:
        raise UpdaterUnavailable(
            "The host-side updater is not installed: run scripts/install-updater.sh on the VM once"
        )
    if st["state"] == "updating" or "update" in st["requested"]:
        raise ValueError("An update is already running or requested")
    target = requests / f"{action}.request"
    try:
        target.write_text(utcnow().isoformat() + "\n", encoding="utf-8")
    except OSError as e:
        raise UpdaterUnavailable(f"Could not leave the request for the host ({e.strerror})") from e
