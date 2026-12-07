"""CISA Known Exploited Vulnerabilities catalog (JSON feed, ~2 MB, conditional GET)."""

from __future__ import annotations

import json
import logging
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.http import Fetcher, FetchError
from app.models import Vulnerability
from app.vulns.state import get_state, set_state
from app.vulns.store import UpsertCounts, upsert_view

log = logging.getLogger(__name__)
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_URL = re.compile(r"https?://[^\s;]+")


def kev_view(e: dict) -> dict:
    notes = e.get("notes") or ""
    return {
        "name": e.get("vulnerabilityName") or "",
        "vendor": e.get("vendorProject") or "",
        "product": e.get("product") or "",
        "description": e.get("shortDescription") or "",
        "date_added": e.get("dateAdded"),
        "due_date": e.get("dueDate"),
        "required_action": e.get("requiredAction") or "",
        "ransomware": e.get("knownRansomwareCampaignUse") or "Unknown",
        "cwes": [c for c in e.get("cwes") or [] if isinstance(c, str)],
        "references": [{"url": u.rstrip(".,"), "source": "CISA KEV"} for u in _URL.findall(notes)][:10],
    }


def collect_kev(db: Session, fetcher: Fetcher) -> UpsertCounts:
    counts = UpsertCounts()
    state = get_state(db, "kev") or {}
    res = fetcher.get(KEV_URL, etag=state.get("etag"), last_modified=state.get("last_modified"))
    if res.not_modified:
        return counts
    try:
        catalog = json.loads(res.content)
        entries = catalog["vulnerabilities"]
    except (ValueError, KeyError) as e:
        raise FetchError(f"unexpected KEV format: {e}") from e
    listed: set[str] = set()
    for e in entries:
        cve = (e.get("cveID") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        listed.add(cve)
        upsert_view(db, cve, "kev", kev_view(e), counts=counts)
    # Entries removed from the catalog (rare): drop the KEV view so the change is visible in history.
    for vuln in db.scalars(select(Vulnerability).where(Vulnerability.is_kev.is_(True))).all():
        if vuln.cve_id not in listed:
            upsert_view(db, vuln.cve_id, "kev", None, counts=counts)
    set_state(
        db,
        "kev",
        {"etag": res.etag, "last_modified": res.last_modified, "catalog_version": catalog.get("catalogVersion")},
    )
    log.info("kev collected", extra={"entries": len(entries), "new": counts.new})
    return counts
