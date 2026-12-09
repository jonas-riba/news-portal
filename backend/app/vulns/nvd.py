"""National Vulnerability Database — CVE API 2.0, queried per inventory CPE pattern.

- `virtualMatchString` matches CPE components exactly (verified: "windows_11" does not find
  "windows_11_24h2"), so only exact patterns are queried; wildcard patterns are used for matching only.
- First run per pattern: CVEs *published* in the last `initial_days` days. Then incremental by
  lastModified since the stored cursor (windows of ≤ 120 days, the API maximum).
- NVD re-analyses old CVEs in bulk, so a modification never imports an old CVE: new records are only
  created when published within `max_age_days` (or listed in KEV); existing records are always updated.
- Rate limit: 5 requests / 30 s without an API key, 50 / 30 s with one (header `apiKey`).
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.http import Fetcher, FetchError
from app.models import Product, Vulnerability
from app.vulns.state import get_state, set_state
from app.vulns.store import UpsertCounts, upsert_view

log = logging.getLogger(__name__)
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
MAX_WINDOW = timedelta(days=120)
MAX_AFFECTED = 200


def _fmt(d: datetime) -> str:
    return d.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def _parse_dt(v: str | None) -> datetime | None:
    if not v:
        return None
    d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _cvss(metrics: dict[str, Any]) -> dict[str, Any] | None:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0] if entries else None)
        if entry:
            data = entry.get("cvssData") or {}
            if data.get("baseScore") is not None:
                return {
                    "score": float(data["baseScore"]),
                    "vector": data.get("vectorString"),
                    "version": data.get("version"),
                }
    return None


def parse_cve(cve: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    desc = next((d["value"] for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
    cwes = sorted(
        {
            d["value"]
            for w in cve.get("weaknesses") or []
            for d in w.get("description") or []
            if d.get("value", "").startswith("CWE-")
        }
    )
    affected: list[dict[str, Any]] = []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable") or len(affected) >= MAX_AFFECTED:
                    continue
                affected.append(
                    {
                        "cpe_criteria": m.get("criteria", "")[:400],
                        "version_start_including": m.get("versionStartIncluding"),
                        "version_start_excluding": m.get("versionStartExcluding"),
                        "version_end_including": m.get("versionEndIncluding"),
                        "version_end_excluding": m.get("versionEndExcluding"),
                    }
                )
    refs = [
        {"url": r["url"], "source": r.get("source"), "tags": r.get("tags") or []}
        for r in cve.get("references") or []
        if r.get("url")
    ]
    view = {
        "description": desc,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "status": cve.get("vulnStatus"),
        "cvss": _cvss(cve.get("metrics") or {}),
        "cwes": cwes,
        "references": [*refs[:40], {"url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id')}", "source": "NVD"}],
        "_affected": affected,
    }
    return view, affected


class NvdClient:
    def __init__(self, fetcher: Fetcher, api_key: str | None) -> None:
        self.fetcher = fetcher
        self.headers = {"apiKey": api_key} if api_key else {}

    def pages(self, params: dict[str, str]):
        start = 0
        while True:
            res = self.fetcher.get(
                API, params={**params, "startIndex": str(start), "resultsPerPage": str(PAGE)}, headers=self.headers
            )
            try:
                data = json.loads(res.content)
            except ValueError as e:
                raise FetchError("NVD returned invalid JSON") from e
            vulns = data.get("vulnerabilities") or []
            yield [v["cve"] for v in vulns if "cve" in v]
            start += len(vulns)
            if not vulns or start >= int(data.get("totalResults") or 0):
                return


def _store(db: Session, cves: list[dict[str, Any]], counts: UpsertCounts, max_age: timedelta, now: datetime) -> None:
    for cve in cves:
        cve_id = (cve.get("id") or "").upper()
        if not cve_id.startswith("CVE-") or cve.get("vulnStatus") == "Rejected":
            continue
        view, affected = parse_cve(cve)
        published = _parse_dt(cve.get("published"))
        recent = published is not None and published >= now - max_age
        upsert_view(db, cve_id, "nvd", view, affected, allow_create=recent, counts=counts)


def collect_nvd(
    db: Session,
    fetcher: Fetcher,
    *,
    api_key: str | None = None,
    initial_days: int = 120,
    max_age_days: int = 365,
    now: datetime | None = None,
) -> UpsertCounts:
    counts = UpsertCounts()
    now = now or datetime.now(UTC)
    client = NvdClient(fetcher, api_key)
    max_age = timedelta(days=max_age_days)
    patterns = sorted(
        {
            p
            for prod in db.scalars(select(Product).where(Product.enabled.is_(True))).all()
            for p in prod.cpe_patterns
            if "*" not in p
        }
    )
    for pattern in patterns:
        key = f"nvd:{pattern}"
        cursor = _parse_dt((get_state(db, key) or {}).get("last_modified_until"))
        if cursor is None:
            windows = [({"pubStartDate": _fmt(now - timedelta(days=min(initial_days, 120))), "pubEndDate": _fmt(now)})]
        else:
            windows, start = [], cursor
            while start < now:
                end = min(start + MAX_WINDOW, now)
                windows.append({"lastModStartDate": _fmt(start), "lastModEndDate": _fmt(end)})
                start = end
        for w in windows:
            for page in client.pages({"virtualMatchString": pattern, **w}):
                _store(db, page, counts, max_age, now)
        set_state(db, key, {"last_modified_until": now.isoformat()})
        db.commit()  # cursor advances per pattern: a later failure does not lose progress

    log.info("nvd collected", extra={"patterns": len(patterns), "new": counts.new})
    return counts


def enrich_kev(
    db: Session, fetcher: Fetcher, *, api_key: str | None = None, limit: int = 25, now: datetime | None = None
) -> UpsertCounts:
    """Fetch NVD data for recently added KEV entries that have none yet → enables structured matching."""
    counts = UpsertCounts()
    now = now or datetime.now(UTC)
    client = NvdClient(fetcher, api_key)
    since = (now - timedelta(days=120)).date()
    pending = db.scalars(
        select(Vulnerability)
        .where(Vulnerability.is_kev.is_(True), Vulnerability.kev_date_added >= since)
        .order_by(Vulnerability.kev_date_added.desc())
    ).all()
    todo = [v.cve_id for v in pending if "nvd" not in (v.source_data or {})][:limit]
    for cve_id in todo:
        for page in client.pages({"cveId": cve_id}):
            _store(db, page, counts, timedelta(days=36500), now)
        db.commit()
    log.info("nvd kev enrichment finished", extra={"enriched": len(todo)})
    return counts


def enrich_cves(
    db: Session,
    fetcher: Fetcher,
    cve_ids: list[str],
    *,
    api_key: str | None = None,
    limit: int = 40,
    now: datetime | None = None,
) -> UpsertCounts:
    """Create/refresh NVD records for specific CVEs the portal does not know yet (e.g. reported by Defender)."""
    counts = UpsertCounts()
    now = now or datetime.now(UTC)
    known = set(db.scalars(select(Vulnerability.cve_id).where(Vulnerability.cve_id.in_(cve_ids))).all())
    todo = [c for c in dict.fromkeys(cve_ids) if c not in known][:limit]
    client = NvdClient(fetcher, api_key)
    for cve_id in todo:
        for page in client.pages({"cveId": cve_id}):
            _store(db, page, counts, timedelta(days=36500), now)
        db.commit()
    log.info("nvd enrichment finished", extra={"requested": len(todo)})
    return counts
