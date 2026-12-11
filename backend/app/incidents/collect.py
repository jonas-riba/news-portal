"""Cyberattack overview: collectors for breaches, ransomware leak-site claims and incident news.

Sources (all verified 2026-12-08):
- Have I Been Pwned  GET https://haveibeenpwned.com/api/v3/breaches          verified breach catalog
- ransomware.live    GET https://api.ransomware.live/v2/recentvictims          latest leak-site posts
- RSS feeds of security newsrooms (BleepingComputer, The Record, DataBreaches.net, SecurityWeek,
  The Hacker News) — only incident articles are kept.

Ransomware leak-site entries are *claims by criminals*; they are stored as verification="claimed"
and labelled as unverified in the UI.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.http import Fetcher, FetchError
from app.collectors.rss import collect_rss
from app.models import Incident, Source
from app.models.base import utcnow
from app.news.text import html_to_text, is_web_url, summarize
from app.services.maintenance import load_retention

log = logging.getLogger(__name__)


@dataclass
class IncidentData:
    external_id: str
    kind: str
    verification: str
    title: str
    url: str
    disclosed_at: datetime
    organisation: str | None = None
    domain: str | None = None
    summary: str = ""
    occurred_at: datetime | None = None
    country: str | None = None
    sector: str | None = None
    threat_actor: str | None = None
    records_affected: int | None = None
    data_classes: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class IncidentCounts:
    seen: int = 0
    new: int = 0
    updated: int = 0
    skipped: int = 0


def _dt(v: str | None) -> datetime | None:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


# --- Have I Been Pwned -------------------------------------------------------------------------


def parse_hibp(breaches: list[dict[str, Any]], max_age_days: int, now: datetime) -> list[IncidentData]:
    out: list[IncidentData] = []
    cutoff = now - timedelta(days=max_age_days)
    for b in breaches:
        if b.get("IsFabricated") or b.get("IsSpamList") or b.get("IsRetired"):
            continue
        added = _dt(b.get("AddedDate"))
        if added is None or added < cutoff:
            continue
        name = b.get("Name") or b.get("Title")
        out.append(
            IncidentData(
                external_id=f"hibp:{name}",
                kind="breach",
                verification="verified" if b.get("IsVerified") else "unverified",
                title=f"{b.get('Title') or name}: data breach",
                url=f"https://haveibeenpwned.com/Breach/{quote(name, safe='')}",
                disclosed_at=added,
                occurred_at=_dt(b.get("BreachDate")),
                organisation=b.get("Title") or name,
                domain=b.get("Domain") or None,
                summary=summarize(html_to_text(b.get("Description") or ""), 500),
                records_affected=b.get("PwnCount"),
                data_classes=list(b.get("DataClasses") or [])[:30],
                tags=[
                    t
                    for t, flag in (
                        ("sensitive", b.get("IsSensitive")),
                        ("malware", b.get("IsMalware")),
                        ("stealer log", b.get("IsStealerLog")),
                    )
                    if flag
                ],
            )
        )
    return out


# --- ransomware.live ---------------------------------------------------------------------------

_MD = re.compile(r"[*_`#>\[\]]")


_UNKNOWN = {"", "not found", "unknown", "n/a", "none", "null", "-"}


def _known(value: object) -> str | None:
    """ransomware.live uses placeholders such as "Not Found" for missing fields."""
    text = str(value or "").strip()
    return None if text.lower() in _UNKNOWN else text


def parse_ransomware_live(victims: list[dict[str, Any]], max_age_days: int, now: datetime) -> list[IncidentData]:
    out: list[IncidentData] = []
    cutoff = now - timedelta(days=max_age_days)
    for v in victims:
        victim = (v.get("victim") or "").strip()
        discovered = _dt(v.get("discovered")) or _dt(v.get("attackdate"))
        if not victim or discovered is None or discovered < cutoff:
            continue
        group = (v.get("group") or "").strip() or None
        press = v.get("press")
        tags = ["press coverage"] if press and str(press).lower() not in ("none", "null", "") else []
        out.append(
            IncidentData(
                external_id=f"rl:{group}:{victim}".lower()[:1000],
                kind="ransomware",
                verification="claimed",
                title=f"{victim} — claimed by the {group} ransomware group" if group else victim,
                url=v["url"] if is_web_url(v.get("url")) else "https://www.ransomware.live/",
                disclosed_at=discovered,
                occurred_at=_dt(v.get("attackdate")),
                organisation=victim[:500],
                domain=(v.get("domain") or None),
                summary=summarize(re.sub(r"\s+", " ", _MD.sub("", v.get("description") or "")).strip(), 400),
                country=_known(v.get("country")),
                sector=_known(v.get("activity")),
                threat_actor=group,
                tags=tags,
                raw={k: v.get(k) for k in ("data_size", "ransom", "press")},
            )
        )
    return out


# --- incident news (RSS) -----------------------------------------------------------------------

_INCIDENT = re.compile(
    r"\b(ransomware|data breach|breach(?:ed|es)?|hack(?:ed|ers? (?:stole|breached|hit|leak))|cyber[- ]?attacks?|"
    r"compromised|data leak|leaked|stolen data|data theft|extortion|intrusion|attacked|disrupted by|"
    r"exposed (?:records|data|database))\b",
    re.I,
)
# German-language newsrooms (heise, inside-it.ch, Netzwoche, Born): the same idea in German.
_INCIDENT_DE = re.compile(
    r"(cyber-?angriff|hacker-?angriff|it-angriff|cyber-?attacke|ransomware-angriff|erpresser|datenleck|"
    r"datenabfluss|datendiebstahl|datenklau|daten (?:gestohlen|erbeutet|abgeflossen|veröffentlicht)|"
    r"\bgestohlen\b|\berbeutet\b|\bgehackt\b|cybervorfall|sicherheitsvorfall|lösegeld|abgeflossen|"
    r"(?:illegale[nrm]?|unbefugte[nrm]?) zugriff|\bleck\b|lahmgelegt)",
    re.I,
)
_EXCLUDE = re.compile(
    r"\b(funding|raises \$|acquires|acquisition|M&A|webinar|podcast|round-?up|deals announced|sponsored|"
    r"anzeige|ratgeber|so schützen|wie sie sich|einladung|"
    # Law enforcement against attackers is not an attack on an organisation.
    r"arrest(?:ed|s)?|dismantle[sd]?|takedown|taken down|extradit\w*|sentenced|pleads? guilty|"
    r"festgenommen|festnahmen?|verhaftet|zerschlag\w*|verurteilt)\b",
    re.I,
)
_RANSOMWARE = re.compile(r"\b(ransomware|erpresser\w*|lösegeld)", re.I)
_BREACH = re.compile(r"\b(breach|leak|stolen|exposed|theft)|daten|leck\b|gestohlen|abgeflossen|abfluss|klau", re.I)
# "<Organisation> confirms/discloses/… " — at most 5 words, a known verb, not a generic attacker subject.
_ORG = re.compile(
    r"^(?P<org>[A-Z0-9][\w&.'’-]*(?:\s+[\w&.'’-]+){0,4}?)\s+"
    r"(?i:confirms|discloses|says|reports|warns|notifies|notifying|investigat\w*|hit\s+by|suffers|struck\s+by|"
    r"reveals|admits|shuts|restores|resumes|recovering|takes)\b"
)
_NOT_ORG = re.compile(
    r"^(hackers?|attackers?|threat|cybercriminals?|ransomware|autonomous|ai[- ]|researchers?|police|report)\b", re.I
)
# German titles: "Cyberangriff auf Ionos", "Sicherheitsvorfall bei solutio", "Cyberangriff trifft Abacus",
# "Nestlé bestätigt Datenabfluss", "Computerschule Bern erleidet Ransomware-Angriff".
_ORG_DE_AFTER = re.compile(
    r"(?:angriff|attacke|vorfall|leck|datenabfluss|datenklau)\s+(?:auf|bei|beim|trifft)\s+(?:den |die |das )?"
    r"(?P<org>[A-ZÄÖÜ0-9][\w&.'’-]*(?:\s+(?!im\b|in\b|nach\b|mit\b|und\b|am\b|vom\b)[\w&.'’-]+){0,3})",
    re.I,
)
_ORG_DE_BEFORE = re.compile(
    r"^(?P<org>[A-ZÄÖÜ0-9][\w&.'’-]*(?:\s+[\w&.'’-]+){0,3}?)\s+"
    r"(?:bestätigt|meldet|erleidet|kämpft|informiert|wird Opfer|ist Opfer|von Cyberangriff)\b"
)
_DACH = [
    (
        re.compile(
            r"\b(Switzerland|Swiss|Schweiz\w*|schweizerisch\w*|Zürich|Zürcher|Bern|Berner|Basel|Basler|Luzern\w*|"
            r"Genf|Genfer|Lausanne|Winterthur|St\.\s?Gallen|Zuger|Aargau\w*|Thurgau\w*|Kanton\w*|Eidgenoss\w*)\b",
            re.I,
        ),
        "CH",
    ),
    (
        re.compile(
            r"\b(Germany|German|Deutschland|deutsche[nrsm]?|Bundesland|Landkreis|Bayern|bayerisch\w*|Berlin\w*|"
            r"München|Hamburg\w*|Köln|Frankfurt|Stuttgart|Düsseldorf|Sachsen|Hessen|NRW|Niedersachsen)\b",
            re.I,
        ),
        "DE",
    ),
    (
        re.compile(r"\b(Austria|Austrian|Österreich\w*|Wien|Wiener|Graz|Linz|Salzburg\w*|Tirol\w*|Kärnten)\b", re.I),
        "AT",
    ),
]
_PREFIX = re.compile(r"^(?:update|neu|exklusiv|breaking)\s*:\s*", re.I)


def _org(title: str) -> str | None:
    t = _PREFIX.sub("", title.strip())
    m = _ORG.match(t)
    if m and not _NOT_ORG.match(m.group("org")):
        return m.group("org").strip()
    for rx in (_ORG_DE_AFTER, _ORG_DE_BEFORE):
        m = rx.search(t) if rx is _ORG_DE_AFTER else rx.match(t)
        if m and not _NOT_ORG.match(m.group("org")):
            org = re.split(r"\s*[:(–—-]\s", m.group("org"))[0].strip(" .,:;")
            if org and not org.lower().startswith(("ransomware", "hacker", "cyber")):
                return org
    return None


def classify_news(
    title: str, text: str, default_country: str | None = None
) -> tuple[str, str | None, str | None] | None:
    """Return (kind, organisation, country) for incident articles, None for everything else.

    `default_country` is the region of a national newsroom (e.g. CH for inside-it.ch); it applies when the
    article names none of the DACH countries itself.
    """
    if not (_INCIDENT.search(title) or _INCIDENT_DE.search(title)) or _EXCLUDE.search(title):
        return None
    kind = (
        "ransomware"
        if _RANSOMWARE.search(title) or _RANSOMWARE.search(text[:600])
        else ("breach" if _BREACH.search(title) else "attack")
    )
    country = next((code for rx, code in _DACH if rx.search(title) or rx.search(text[:800])), None)
    return kind, _org(title), country or default_country


def items_from_rss(
    source: Source, fetcher: Fetcher, max_age_days: int, now: datetime
) -> tuple[list[IncidentData], int, Any]:
    res = collect_rss(fetcher, source.url, source.etag, source.last_modified)
    cutoff = now - timedelta(days=max_age_days)
    out: list[IncidentData] = []
    skipped = 0
    for item in res.items:
        text = html_to_text(item.content_html)
        cls = classify_news(item.title, text, (source.fetch_config or {}).get("default_country"))
        if cls is None or not is_web_url(item.url) or (item.published_at and item.published_at < cutoff):
            skipped += 1
            continue
        kind, org, country = cls
        out.append(
            IncidentData(
                external_id=item.external_id[:1000],
                kind=kind,
                verification="reported",
                title=item.title[:1000],
                url=item.url,
                disclosed_at=item.published_at or now,
                organisation=org,
                country=country,
                summary=summarize(text, 420),
                tags=item.tags[:8],
            )
        )
    return out, skipped, res


# --- runner entry point ------------------------------------------------------------------------


def _json(fetcher: Fetcher, source: Source) -> tuple[Any, Any]:
    res = fetcher.get(
        source.url, etag=source.etag, last_modified=source.last_modified, headers={"Accept": "application/json"}
    )
    if res.not_modified:
        return None, res
    try:
        return json.loads(res.content), res
    except ValueError as e:
        raise FetchError(f"{source.name} returned invalid JSON") from e


def collect_incident_source(
    db: Session, fetcher: Fetcher, source: Source, now: datetime | None = None
) -> dict[str, int]:
    now = now or utcnow()
    max_age = int((source.fetch_config or {}).get("max_age_days") or 365)
    policy = load_retention(db)
    if policy["enabled"]:  # never collect what retention would delete again
        max_age = min(max_age, int(policy["incidents_days"]))
    skipped = 0
    if source.kind == "rss":
        items, skipped, res = items_from_rss(source, fetcher, max_age, now)
    elif source.kind in ("hibp", "ransomware_live"):
        data, res = _json(fetcher, source)
        if data is None:
            items = []
        elif not isinstance(data, list):
            raise FetchError(f"{source.name}: expected a JSON list")
        else:
            items = (parse_hibp if source.kind == "hibp" else parse_ransomware_live)(data, max_age, now)
            skipped = len(data) - len(items)
    else:
        raise FetchError(f"kind {source.kind!r} is not supported for incident sources")

    counts = IncidentCounts(seen=len(items) + skipped, skipped=skipped)
    existing = {i.external_id: i for i in db.scalars(select(Incident).where(Incident.source_id == source.id)).all()}
    for it in items:
        values = {k: getattr(it, k) for k in IncidentData.__dataclass_fields__ if k != "external_id"}
        inc = existing.get(it.external_id)
        if inc is None:
            inc = Incident(source_id=source.id, external_id=it.external_id, collected_at=now, **values)
            db.add(inc)
            existing[it.external_id] = inc
            counts.new += 1
        elif any(getattr(inc, k) != v for k, v in values.items()):
            for k, v in values.items():
                setattr(inc, k, v)
            counts.updated += 1
    if not res.not_modified:
        source.etag, source.last_modified = res.etag, res.last_modified
        source.last_item_count = counts.seen
    source.last_success_at, source.last_error = now, None
    db.flush()
    return {"seen": counts.seen, "new": counts.new, "updated": counts.updated, "skipped": counts.skipped}
