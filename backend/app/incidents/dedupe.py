"""Link reports of the same cyberattack from different sources.

The same attack often arrives several times: a ransomware group claims it, then newsrooms report it,
sometimes in two languages. Each source keeps its own row (different verification levels, see D12), but
lists and counts should show the incident once. Reports whose organisation names match after
normalisation and that were disclosed within WINDOW_DAYS of the first one form a group. The best
report (verified > reported > claimed > unverified, then the earliest) stays visible; the others get
`duplicate_of_id` and are shown under it as "also reported by".

The links are recomputed for the recent past after every collection, so they follow new reports and
re-classified rows. Missing country / sector / threat actor of the main report are filled in from the
others (a Swiss newsroom report tells where a claimed victim is).
"""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models import Incident
from app.models.base import utcnow

WINDOW_DAYS = 7
LOOKBACK_DAYS = 60
RANK = {"verified": 0, "reported": 1, "claimed": 2, "unverified": 3}
# Legal forms and filler words that differ between sources ("Nestlé S.A." vs "Nestlé").
_FILLER = {
    "ag", "gmbh", "mbh", "kg", "co", "sa", "sarl", "srl", "spa", "bv", "nv", "ab", "as", "oy", "plc", "inc",
    "incorporated", "corp", "corporation", "ltd", "limited", "llc", "llp", "lp", "group", "gruppe", "holding",
    "holdings", "the", "und", "and", "company", "se",
}  # fmt: skip
# Names that are placeholders, not organisations.
_PLACEHOLDER = {"", "censored", "unknown", "n/a", "na", "none", "redacted", "-"}


def org_key(name: str | None) -> str | None:
    """Comparable form of an organisation name; None when it cannot identify an organisation."""
    if not name:
        return None
    text = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    if text.strip() in _PLACEHOLDER:
        return None
    # a domain as name ("lbb-treuhand.de", "www.example.ch") → its main label
    if re.fullmatch(r"(www\.)?[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}", text.strip()):
        text = text.strip().removeprefix("www.").rsplit(".", 1)[0].replace(".", " ")
    text = re.sub(r"\b([a-z])\.", r"\1", text)  # dotted abbreviations: "s.a." → "sa", "u.s." → "us"
    words = [w for w in re.split(r"[^a-z0-9]+", text) if w and w not in _FILLER]
    key = "".join(words)
    return key if len(key) >= 3 else None


def link_duplicates(db: Session, now: datetime | None = None) -> dict[str, int]:
    """Recompute duplicate links for incidents disclosed in the last LOOKBACK_DAYS. Returns counts."""
    now = now or utcnow()
    since = now - timedelta(days=LOOKBACK_DAYS)
    rows = db.scalars(select(Incident).where(Incident.disclosed_at >= since).order_by(Incident.disclosed_at)).all()
    db.execute(update(Incident).where(Incident.disclosed_at >= since).values(duplicate_of_id=None))

    groups: dict[str, list[list[Incident]]] = {}
    for inc in rows:
        key = org_key(inc.organisation)
        if key is None:
            continue
        clusters = groups.setdefault(key, [])
        if clusters and inc.disclosed_at - clusters[-1][0].disclosed_at <= timedelta(days=WINDOW_DAYS):
            clusters[-1].append(inc)
        else:
            clusters.append([inc])

    linked = 0
    for clusters in groups.values():
        for members in clusters:
            if len(members) < 2 or len({m.source_id for m in members}) < 2:
                continue  # one source repeating itself is not a cross-source duplicate
            main = min(members, key=lambda m: (RANK.get(m.verification, 9), m.disclosed_at, m.id))
            for m in members:
                if m is main:
                    continue
                m.duplicate_of_id = main.id
                linked += 1
                for field in ("country", "sector", "threat_actor"):
                    if getattr(main, field) is None and getattr(m, field) is not None:
                        setattr(main, field, getattr(m, field))
    db.flush()
    return {"seen": len(rows), "updated": linked}
