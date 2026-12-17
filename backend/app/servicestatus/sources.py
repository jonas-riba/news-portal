"""Read the public status pages of the monitored services. No accounts, keys or tenant connections.

Each provider returns a Reading: the current state of its components plus current / recent incidents.
Parsers are pure functions (tested with real samples in tests/fixtures/service_status/).

Sources (all public, checked 2026-12-17):
- Microsoft: status.cloud.microsoft JSON API (Microsoft 365, Azure, Power Platform, consumer services)
  and status.dev.azure.com (Azure DevOps). Tenant-specific health needs a tenant connection and is
  deliberately not used here.
- NinjaOne, Huntress: Atlassian Statuspage API (/api/v2/summary.json).
- Bitwarden: Hund.io page — its JSON API needs a key, so the public HTML page and its Atom feed are read.
- Printix: part of the Tungsten Automation status page (incident.io), component "Printix".
"""

from __future__ import annotations

import calendar
import html
import json
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

import feedparser
from bs4 import BeautifulSoup

from app.collectors.http import Fetcher, FetchError


class StatusParseError(Exception):
    """The status page answered, but not in the expected format."""


@dataclass
class ComponentReading:
    key: str
    name: str
    group: str | None
    status: str  # one of app.models.service_status.SERVICE_STATES
    note: str | None = None


@dataclass
class IncidentInfo:
    title: str
    status: str | None = None
    impact: str | None = None
    url: str | None = None
    started_at: str | None = None  # ISO 8601
    updated_at: str | None = None
    ongoing: bool = True
    detail: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Reading:
    components: list[ComponentReading]
    incidents: list[IncidentInfo] = field(default_factory=list)
    # False when part of the provider could not be read: components missing from the reading are then
    # "unknown" for now instead of being retired as no longer listed.
    complete: bool = True


@dataclass(frozen=True)
class Provider:
    key: str
    name: str
    page_url: str
    read: Callable[[Fetcher], Reading]


# --- helpers ------------------------------------------------------------------------------------------
def _json(fetcher: Fetcher, url: str) -> Any:
    try:
        return json.loads(fetcher.get(url, headers={"Accept": "application/json"}).content)
    except json.JSONDecodeError as e:
        raise StatusParseError(f"no JSON from {url}") from e


def _text(markup: str | None, limit: int = 400) -> str | None:
    if not markup:
        return None
    text = BeautifulSoup(markup, "html.parser").get_text(" ", strip=True)
    text = re.sub(r"\s+", " ", html.unescape(text)).strip()
    if not text:
        return None
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def _feed_time(entry: Any, *names: str) -> str | None:
    for name in names:
        # keys(), not get(): feedparser maps a missing "updated" to "published" with a deprecation warning
        t = entry[f"{name}_parsed"] if f"{name}_parsed" in entry.keys() else None
        if t:
            return datetime.fromtimestamp(calendar.timegm(t), UTC).isoformat()
    return None


# --- Atlassian Statuspage (NinjaOne, Huntress) ---------------------------------------------------------
STATUSPAGE_STATES = {
    "operational": "operational",
    "degraded_performance": "degraded",
    "partial_outage": "partial_outage",
    "major_outage": "major_outage",
    "under_maintenance": "maintenance",
}


def parse_statuspage(data: dict[str, Any]) -> Reading:
    comps = data.get("components")
    if not isinstance(comps, list):
        raise StatusParseError("Statuspage summary without components")
    groups = {c.get("id"): c.get("name") for c in comps if c.get("group")}
    components = [
        ComponentReading(
            key=str(c["id"]),
            name=str(c.get("name") or c["id"]),
            group=groups.get(c.get("group_id")),
            status=STATUSPAGE_STATES.get(str(c.get("status")), "degraded"),
        )
        for c in sorted(comps, key=lambda c: c.get("position") or 0)
        if not c.get("group") and c.get("id")
    ]
    incidents = [
        IncidentInfo(
            title=str(i.get("name") or "Incident"),
            status=i.get("status"),
            impact=i.get("impact"),
            url=i.get("shortlink"),
            started_at=i.get("started_at") or i.get("created_at"),
            updated_at=i.get("updated_at"),
            detail=_text((i.get("incident_updates") or [{}])[0].get("body")),
        )
        for i in data.get("incidents") or []
    ]
    for m in data.get("scheduled_maintenances") or []:
        if m.get("status") in ("completed", "resolved"):
            continue
        incidents.append(
            IncidentInfo(
                title=str(m.get("name") or "Maintenance"),
                status="maintenance in progress" if m.get("status") == "in_progress" else "maintenance scheduled",
                impact="maintenance",
                url=m.get("shortlink"),
                started_at=m.get("scheduled_for"),
                updated_at=m.get("updated_at"),
                ongoing=m.get("status") == "in_progress",
                detail=_text((m.get("incident_updates") or [{}])[0].get("body")),
            )
        )
    return Reading(components, incidents)


def statuspage_reader(base_url: str) -> Callable[[Fetcher], Reading]:
    def read(fetcher: Fetcher) -> Reading:
        return parse_statuspage(_json(fetcher, f"{base_url}/api/v2/summary.json"))

    return read


# --- Microsoft (public pages only) ----------------------------------------------------------------------
_MS_OK = {"operational", "available", "serviceoperational", "servicerestored", "resolved", "falsepositive"}


def ms_state(status: str | None) -> str:
    """status.cloud.microsoft uses "Operational" / "Available" when all is well; anything else is an issue."""
    s = re.sub(r"[^a-z]", "", (status or "").lower())
    if not s:
        return "unknown"
    if s in _MS_OK or s.startswith("postincident"):
        return "operational"
    if "maintenance" in s:
        return "maintenance"
    if "interruption" in s or "outage" in s:
        return "major_outage"
    return "degraded"  # investigating, degradation, restoring, extended recovery …


def _ms_post(post: dict[str, Any], key: str, name: str, group: str) -> tuple[ComponentReading, IncidentInfo | None]:
    state = ms_state(post.get("Status"))
    title = (post.get("Title") or "").strip()
    note = None if state == "operational" else (title or f"Status: {post.get('Status')}")
    incident = None
    if state != "operational":
        incident = IncidentInfo(
            title=f"{name}: {title or post.get('Status')}",
            status=str(post.get("Status") or ""),
            started_at=post.get("AuthoredDateTime"),
            updated_at=post.get("LastUpdatedTime"),
            url="https://status.cloud.microsoft",
            detail=_text(post.get("Message")),
        )
    return ComponentReading(key, name, group, state, note), incident


def parse_ms_post(data: Any, key: str, name: str, group: str) -> tuple[ComponentReading, IncidentInfo | None]:
    """A single-object feed (/api/posts/mac, /azure, /ppac)."""
    if isinstance(data, list):  # tolerate a one-element list
        data = data[0] if data else {}
    if not isinstance(data, dict) or "Status" not in data:
        raise StatusParseError(f"unexpected Microsoft status format for {name}")
    return _ms_post(data, key, name, group)


def parse_ms_consumer(data: Any) -> tuple[list[ComponentReading], list[IncidentInfo]]:
    if not isinstance(data, list):
        raise StatusParseError("unexpected Microsoft consumer status format")
    comps: list[ComponentReading] = []
    incidents: list[IncidentInfo] = []
    seen: set[str] = set()
    for post in data:
        name = str(post.get("ServiceDisplayName") or post.get("ServiceWorkloadName") or "").strip()
        if not name or name in seen:
            continue
        seen.add(name)
        comp, inc = _ms_post(post, f"consumer:{post.get('ServiceWorkloadName') or name}", name, "Consumer services")
        comps.append(comp)
        if inc:
            incidents.append(inc)
    return comps, incidents


DEVOPS_STATES = {"healthy": "operational", "advisory": "degraded", "degraded": "degraded", "unhealthy": "major_outage"}
_RANK = {s: i for i, s in enumerate(("operational", "maintenance", "degraded", "partial_outage", "major_outage"))}


def parse_azure_devops(data: dict[str, Any]) -> tuple[ComponentReading, IncidentInfo | None]:
    services = data.get("services")
    if not isinstance(services, list):
        raise StatusParseError("unexpected Azure DevOps health format")
    overall = data.get("status") or {}
    message = (overall.get("message") or "").strip() or None
    # "advisory" is also used for announced maintenance ("Service maintenance is in effect").
    advisory = "maintenance" if "maintenance" in (message or "").lower() else "degraded"
    worst = "operational"
    affected: list[str] = []
    for svc in services:
        for geo in svc.get("geographies") or []:
            health = str(geo.get("health"))
            st = advisory if health == "advisory" else DEVOPS_STATES.get(health, "degraded")
            if st != "operational":
                affected.append(f"{svc.get('id')} ({geo.get('name')})")
            if _RANK[st] > _RANK[worst]:
                worst = st
    note = ", ".join(affected[:6]) + (" …" if len(affected) > 6 else "") if affected else None
    if not note and overall.get("health") not in (None, "healthy"):
        note = message  # e.g. "Service maintenance is in effect" while every service is healthy
    incident = None
    if worst != "operational":
        incident = IncidentInfo(
            title=f"Azure DevOps: {message or 'service issue'}",
            status=str(overall.get("health")),
            updated_at=data.get("lastUpdated"),
            url="https://status.dev.azure.com",
            detail=note,
        )
    return ComponentReading("azure-devops", "Azure DevOps", "Azure", worst, note), incident


MS_BASE = "https://status.cloud.microsoft/api/posts"
MS_POSTS = [  # (feed, key, name, group)
    ("mac", "m365", "Microsoft 365 (business services)", "Microsoft 365"),
    ("ppac", "power-platform", "Power Platform", "Power Platform"),
    ("azure", "azure", "Azure", "Azure"),
]


def read_microsoft(fetcher: Fetcher) -> Reading:
    """Each part is read separately: one failing feed marks only its own component as unknown."""
    reading = Reading([])
    failures: list[str] = []

    def unknown(key: str, name: str, group: str, error: Exception) -> None:
        failures.append(name)
        reading.components.append(ComponentReading(key, name, group, "unknown", f"Could not be checked: {error}"))

    for feed, key, name, group in MS_POSTS:
        try:
            comp, inc = parse_ms_post(_json(fetcher, f"{MS_BASE}/{feed}"), key, name, group)
        except (FetchError, StatusParseError) as e:
            unknown(key, name, group, e)
            continue
        reading.components.append(comp)
        if inc:
            reading.incidents.append(inc)
    try:
        comp, inc = parse_azure_devops(_json(fetcher, "https://status.dev.azure.com/_apis/status/health"))
        reading.components.append(comp)
        if inc:
            reading.incidents.append(inc)
    except (FetchError, StatusParseError) as e:
        unknown("azure-devops", "Azure DevOps", "Azure", e)
    try:
        comps, incs = parse_ms_consumer(_json(fetcher, f"{MS_BASE}/m365Consumer"))
        reading.components.extend(comps)
        reading.incidents.extend(incs)
    except (FetchError, StatusParseError):
        failures.append("consumer services")
        reading.complete = False  # their components show as "unknown" until the next good check
    if len(failures) == len(MS_POSTS) + 2:
        raise StatusParseError("no Microsoft status source answered")
    return reading


# --- Bitwarden (Hund.io) ----------------------------------------------------------------------------
def hund_state(classes: list[str], title: str | None) -> str:
    words = {c.lower() for c in classes} | set((title or "").lower().split())
    if "operational" in words:
        return "operational"
    if "maintenance" in words:
        return "maintenance"
    if "degraded" in words:
        return "degraded"
    if "outage" in words:
        return "partial_outage" if "partial" in words else "major_outage"
    return "unknown"


def parse_bitwarden_page(markup: str | bytes) -> list[ComponentReading]:
    soup = BeautifulSoup(markup, "html.parser")
    comps: list[ComponentReading] = []
    for group in soup.select("section.group"):
        h2 = group.find("h2")
        group_name = h2.get_text(strip=True) if h2 else None
        for item in group.select("div.item"):
            link = item.select_one(".info .name a") or item.select_one(".info .name")
            state = item.select_one(".status .state")
            if not link or not state:
                continue
            name = link.get_text(strip=True)
            href = link.get("href") if link.name == "a" else None
            key = str(href).rsplit("/", 1)[-1] if href else f"{group_name}:{name}"
            status = hund_state(list(state.get("class") or []), state.get("title"))
            note = None if status == "operational" else (state.get("title") or None)
            comps.append(ComponentReading(key, name, group_name, status, note))
    if not comps:
        raise StatusParseError("no components found on the Bitwarden status page")
    return comps


_FEED_PREFIX = re.compile(r"^\[([^\]]+)\]\s*")
_CLOSED = {"ended", "resolved", "completed", "complete", "information", "informational"}


def parse_bitwarden_feed(content: bytes, limit: int = 8) -> list[IncidentInfo]:
    feed = feedparser.parse(content)
    out: list[IncidentInfo] = []
    for e in feed.entries[:limit]:
        title = (e.get("title") or "").strip()
        m = _FEED_PREFIX.match(title)
        state = m.group(1) if m else None
        out.append(
            IncidentInfo(
                title=_FEED_PREFIX.sub("", title) or "Status update",
                status=state,
                url=e.get("link"),
                started_at=_feed_time(e, "published"),
                updated_at=_feed_time(e, "updated", "published"),
                ongoing=bool(state) and state.lower() not in _CLOSED,
                detail=_text(e.get("summary")),
            )
        )
    return out


def read_bitwarden(fetcher: Fetcher) -> Reading:
    comps = parse_bitwarden_page(fetcher.get("https://status.bitwarden.com/").content)
    try:
        incidents = parse_bitwarden_feed(fetcher.get("https://status.bitwarden.com/state_feed/feed").content)
    except FetchError:
        incidents = []  # the component states are what matters; the feed is extra
    return Reading(comps, incidents)


# --- Printix (Tungsten Automation status page, incident.io) ---------------------------------------------
INCIDENTIO_STATES = {
    "operational": "operational",
    "degraded_performance": "degraded",
    "partial_outage": "partial_outage",
    "full_outage": "major_outage",
    "under_maintenance": "maintenance",
}
TUNGSTEN_PAGE = "https://status.tungstencloud.com"
PRINTIX_COMPONENTS = {"printix"}


def _structure_components(items: list[dict[str, Any]], group: str | None = None) -> list[tuple[str, str, str | None]]:
    out: list[tuple[str, str, str | None]] = []
    for it in items:
        if comp := it.get("component"):
            out.append((str(comp.get("component_id") or comp.get("id")), str(comp.get("name")), group))
        elif grp := it.get("group"):
            name = grp.get("name")
            out.extend(_structure_components([{"component": c} for c in grp.get("components") or []], name))
    return out


def _affects(entry: dict[str, Any], ids: set[str], names: set[str]) -> dict[str, str]:
    """component id → incident.io status, for the watched components this entry affects."""
    found: dict[str, str] = {}
    for a in entry.get("affected_components") or entry.get("components") or []:
        cid = str(a.get("component_id") or a.get("id") or "")
        if cid in ids or str(a.get("name", "")).lower() in names:
            found[cid] = str(a.get("status") or a.get("current_status") or "")
    return found


def parse_incidentio_widget(data: dict[str, Any], watch: set[str] = PRINTIX_COMPONENTS) -> Reading:
    summary = data.get("summary")
    if not isinstance(summary, dict) or not isinstance(summary.get("structure"), dict):
        raise StatusParseError("unexpected incident.io status format")
    all_comps = _structure_components(summary["structure"].get("items") or [])
    watched = [(cid, name, grp) for cid, name, grp in all_comps if name.lower() in watch]
    if not watched:
        raise StatusParseError(f"component {', '.join(sorted(watch))} not found on {TUNGSTEN_PAGE}")
    ids = {cid for cid, _, _ in watched}
    state = {cid: "operational" for cid in ids}
    worst_rank = {cid: 0 for cid in ids}

    def mark(cid: str, raw: str) -> None:
        st = INCIDENTIO_STATES.get(raw, "degraded")
        if cid in state and _RANK[st] > worst_rank[cid]:
            state[cid], worst_rank[cid] = st, _RANK[st]

    for a in summary.get("affected_components") or []:
        mark(str(a.get("component_id") or a.get("id")), str(a.get("status")))
    incidents: list[IncidentInfo] = []
    for key, ongoing, maint in (
        ("ongoing_incidents", True, False),
        ("in_progress_maintenances", True, True),
        ("scheduled_maintenances", False, True),
    ):
        for entry in summary.get(key) or []:
            hit = _affects(entry, ids, watch)
            if not hit and not any(w in str(entry.get("name", "")).lower() for w in watch):
                continue
            if ongoing:
                for cid, raw in hit.items():
                    mark(cid, "under_maintenance" if maint else raw)
            incidents.append(
                IncidentInfo(
                    title=str(entry.get("name") or ("Maintenance" if maint else "Incident")),
                    status=entry.get("status") or ("maintenance" if maint else None),
                    impact="maintenance" if maint else entry.get("current_worst_impact"),
                    url=entry.get("url") or TUNGSTEN_PAGE,
                    started_at=entry.get("started_at") or entry.get("starts_at"),
                    updated_at=entry.get("last_update_at"),
                    ongoing=ongoing,
                    detail=_text(entry.get("last_update_message")),
                )
            )
    comps = [ComponentReading(cid, name, grp, state[cid]) for cid, name, grp in watched]
    return Reading(comps, incidents)


_RSS_STATUS = re.compile(r"<b>\s*Status:\s*([^<(]+)", re.I)
_RSS_NOISE = re.compile(r"<b>\s*Status:.*?</b>|<b>\s*Affected components.*", re.S | re.I)


def parse_tungsten_history(content: bytes, watch: set[str] = PRINTIX_COMPONENTS, limit: int = 6) -> list[IncidentInfo]:
    """Recent incidents / maintenance from the region's RSS history, only those that mention Printix."""
    out: list[IncidentInfo] = []
    for e in feedparser.parse(content).entries:
        title = (e.get("title") or "").strip()
        body = e.get("summary") or ""
        if not any(w in (title + " " + body).lower() for w in watch):
            continue
        m = _RSS_STATUS.search(body)
        state = m.group(1).strip() if m else None
        out.append(
            IncidentInfo(
                title=title or "Status update",
                status=state,
                url=e.get("link"),
                started_at=_feed_time(e, "published"),
                updated_at=_feed_time(e, "updated", "published"),
                ongoing=bool(state) and state.lower() not in _CLOSED,
                detail=_text(_RSS_NOISE.sub("", body)),
            )
        )
        if len(out) >= limit:
            break
    return out


def read_printix(fetcher: Fetcher) -> Reading:
    reading = parse_incidentio_widget(_json(fetcher, f"{TUNGSTEN_PAGE}/proxy/status.tungstencloud.com"))
    try:
        history = parse_tungsten_history(fetcher.get(f"{TUNGSTEN_PAGE}/europe/history.rss").content)
    except FetchError:
        history = []
    seen = {i.title for i in reading.incidents}
    reading.incidents.extend(i for i in history if i.title not in seen)
    return reading


PROVIDERS: list[Provider] = [
    Provider("microsoft", "Microsoft", "https://status.cloud.microsoft", read_microsoft),
    Provider("ninjaone", "NinjaOne", "https://status.ninjaone.com", statuspage_reader("https://status.ninjaone.com")),
    Provider("huntress", "Huntress", "https://status.huntress.com", statuspage_reader("https://status.huntress.com")),
    Provider("printix", "Printix", f"{TUNGSTEN_PAGE}/europe", read_printix),
    Provider("bitwarden", "Bitwarden", "https://status.bitwarden.com", read_bitwarden),
]
