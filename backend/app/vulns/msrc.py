"""Microsoft Security Response Center — CVRF API v3 (monthly security update documents).

    GET https://api.msrc.microsoft.com/cvrf/v3.0/updates        list of documents (ID "2026-Nov")
    GET https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/<ID>       CVRF document as JSON (≈20 MB)

Microsoft re-publishes old documents frequently, so only documents first released within the last
`months` months are considered, and each is re-downloaded only when its CurrentReleaseDate changed.
MSRC also covers Microsoft cloud services (Teams, SharePoint Online, …) that have no CPE.
"""

from __future__ import annotations

import html
import json
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.collectors.http import Fetcher, FetchError
from app.vulns.state import get_state, set_state
from app.vulns.store import UpsertCounts, upsert_view

log = logging.getLogger(__name__)
BASE = "https://api.msrc.microsoft.com/cvrf/v3.0"
HEADERS = {"Accept": "application/json"}
_TAG = re.compile(r"<[^>]+>")

# CVRF enumerations
THREAT_IMPACT, THREAT_EXPLOIT_STATUS, THREAT_SEVERITY = 0, 1, 3
REMEDIATION_WORKAROUND, REMEDIATION_MITIGATION, REMEDIATION_VENDOR_FIX = 0, 1, 2
STATUS_KNOWN_AFFECTED = 3
SEVERITY_RANK = {"critical": 4, "important": 3, "moderate": 2, "low": 1}


def _text(v: Any) -> str:
    if isinstance(v, dict):
        v = v.get("Value")
    return re.sub(r"\s+", " ", html.unescape(_TAG.sub(" ", v or ""))).strip()


def _exploit_flags(desc: str) -> tuple[bool, bool]:
    """'Publicly Disclosed:No;Exploited:Yes;Latest Software Release:…' → (exploited, disclosed)."""
    fields = dict(part.split(":", 1) for part in desc.split(";") if ":" in part)
    return fields.get("Exploited", "").strip().lower() == "yes", fields.get(
        "Publicly Disclosed", ""
    ).strip().lower() == "yes"


def parse_vulnerability(v: dict[str, Any], names: dict[str, str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    notes = {(n.get("Title") or "").lower(): n.get("Value") for n in v.get("Notes") or []}
    exploited = disclosed = False
    impacts: set[str] = set()
    severities: set[str] = set()
    for t in v.get("Threats") or []:
        desc = _text(t.get("Description"))
        if t.get("Type") == THREAT_EXPLOIT_STATUS:
            e, d = _exploit_flags(desc)
            exploited, disclosed = exploited or e, disclosed or d
        elif t.get("Type") == THREAT_IMPACT and desc:
            impacts.add(desc)
        elif t.get("Type") == THREAT_SEVERITY and desc:
            severities.add(desc)
    severity = max(severities, key=lambda s: SEVERITY_RANK.get(s.lower(), 0), default=None)

    best: dict[str, Any] | None = None
    for c in v.get("CVSSScoreSets") or []:
        score = c.get("BaseScore")
        if isinstance(score, (int, float)) and (best is None or score > best["score"]):
            vector = c.get("Vector") or ""
            best = {
                "score": float(score),
                "vector": vector,
                "version": vector.split("/")[0].removeprefix("CVSS:") or None,
            }

    affected_ids = [
        pid
        for s in v.get("ProductStatuses") or []
        if s.get("Type") == STATUS_KNOWN_AFFECTED
        for pid in s.get("ProductID") or []
    ]
    fixes: dict[str, dict[str, Any]] = {}
    patches: list[dict[str, Any]] = []
    mitigations: list[str] = []
    for r in v.get("Remediations") or []:
        rtype = r.get("Type")
        desc = _text(r.get("Description"))
        if rtype == REMEDIATION_VENDOR_FIX:
            kb = desc if desc.isdigit() else None
            entry = {
                "kb": f"KB{kb}" if kb else None,
                "url": r.get("URL") or None,
                "fixed_build": r.get("FixedBuild") or None,
                "type": r.get("SubType") or "Vendor fix",
            }
            if entry not in patches:
                patches.append(entry)
            for pid in r.get("ProductID") or []:
                f = fixes.setdefault(pid, {"kbs": set(), "fixed_build": None})
                if kb:
                    f["kbs"].add(f"KB{kb}")
                if r.get("FixedBuild"):
                    f["fixed_build"] = r["FixedBuild"]
        elif rtype in (REMEDIATION_WORKAROUND, REMEDIATION_MITIGATION) and desc and desc.lower() != "none":
            label = "Workaround" if rtype == REMEDIATION_WORKAROUND else "Mitigation"
            text = f"{label}: {desc}"
            if text not in mitigations:
                mitigations.append(text)

    revisions = v.get("RevisionHistory") or []
    dates = sorted(r.get("Date") for r in revisions if r.get("Date"))
    cve = v.get("CVE")
    affected = [
        {
            "product_name": names.get(pid, pid)[:400],
            "fixed_build": (fixes.get(pid) or {}).get("fixed_build"),
            "kb_articles": sorted((fixes.get(pid) or {}).get("kbs") or []),
        }
        for pid in dict.fromkeys(affected_ids)
    ]
    view = {
        "title": _text(v.get("Title")),
        "description": _text(notes.get("description")),
        "published": dates[0] if dates else None,
        "last_modified": dates[-1] if dates else None,
        "severity": severity,
        "impact": ", ".join(sorted(impacts)) or None,
        "exploited": exploited,
        "publicly_disclosed": disclosed,
        "cvss": best,
        "cwes": [c.get("ID") for c in v.get("CWE") or [] if c.get("ID")],
        "patches": patches[:20],
        "mitigations": "\n\n".join(mitigations)[:4000] or None,
        "references": [{"url": f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}", "source": "MSRC"}],
        "_affected": affected,
    }
    return view, affected


def _skip(affected: list[dict[str, Any]], prefixes: tuple[str, ...]) -> bool:
    return bool(prefixes) and bool(affected) and all(a["product_name"].lower().startswith(prefixes) for a in affected)


def collect_msrc(
    db: Session, fetcher: Fetcher, months: int = 3, skip_prefixes: tuple[str, ...] = (), now: datetime | None = None
) -> UpsertCounts:
    counts = UpsertCounts()
    now = now or datetime.now(UTC)
    res = fetcher.get(f"{BASE}/updates", headers=HEADERS)
    try:
        docs = json.loads(res.content)["value"]
    except (ValueError, KeyError) as e:
        raise FetchError(f"unexpected MSRC updates format: {e}") from e
    cutoff = now - timedelta(days=31 * months)
    state: dict[str, str] = get_state(db, "msrc:docs") or {}
    lowered = tuple(p.lower() for p in skip_prefixes)
    for doc in sorted(docs, key=lambda d: d.get("InitialReleaseDate") or ""):
        released = datetime.fromisoformat(
            (doc.get("InitialReleaseDate") or "1970-01-01T00:00:00Z").replace("Z", "+00:00")
        )
        if released < cutoff:
            continue
        doc_id, revision = doc["ID"], doc.get("CurrentReleaseDate")
        if state.get(doc_id) == revision:
            continue
        content = fetcher.get(doc.get("CvrfUrl") or f"{BASE}/cvrf/{doc_id}", headers=HEADERS).content
        try:
            cvrf = json.loads(content)
        except ValueError as e:
            raise FetchError(f"MSRC document {doc_id} is not valid JSON") from e
        names = {p["ProductID"]: p["Value"] for p in (cvrf.get("ProductTree") or {}).get("FullProductName") or []}
        for v in cvrf.get("Vulnerability") or []:
            cve = (v.get("CVE") or "").upper()
            if not cve.startswith("CVE-"):
                continue
            view, affected = parse_vulnerability(v, names)
            view["release"] = doc_id
            if _skip(affected, lowered):
                counts.skipped += 1
                continue
            upsert_view(db, cve, "msrc", view, affected, counts=counts)
        state[doc_id] = revision
        set_state(db, "msrc:docs", dict(state))
        db.commit()  # one document at a time: progress survives a later failure
        log.info("msrc document processed", extra={"doc": doc_id, "new": counts.new})
    return counts
