"""FIRST.org EPSS (Exploit Prediction Scoring System) — daily scores for every published CVE.

    GET https://epss.empiricalsecurity.com/epss_scores-current.csv.gz   (≈3 MB, redirects to the dated file)

    #model_version:v2026.06.15,score_date:2026-12-08T12:00:19Z
    cve,epss,percentile
    CVE-1999-0001,0.04753,0.92157

EPSS is the probability (0–1) that exploitation activity for a CVE is observed in the next 30 days;
the percentile ranks it against all scored CVEs. It complements CVSS (impact) and KEV (already
exploited). Only CVEs already in the portal are updated (and only when their score changed).
"""

from __future__ import annotations

import csv
import gzip
import io
import logging
import re
from datetime import date

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.collectors.http import Fetcher, FetchError
from app.models import Vulnerability
from app.vulns.state import set_state

log = logging.getLogger(__name__)
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
STATE_KEY = "epss:score_date"
_SCORE_DATE = re.compile(r"score_date:(\d{4}-\d{2}-\d{2})")
# EPSS ≥ 10 %: a commonly used threshold for "likely to be exploited soon".
HIGH_EPSS = 0.1


def parse_epss(content: bytes) -> tuple[date | None, dict[str, tuple[float, float]]]:
    if content[:2] == b"\x1f\x8b":  # served as a .gz file (not as Content-Encoding)
        try:
            content = gzip.decompress(content)
        except (OSError, EOFError) as e:
            raise FetchError(f"EPSS file is not valid gzip: {e}") from e
    text = content.decode("utf-8", errors="replace")
    lines = text.splitlines()
    score_date = None
    if lines and lines[0].startswith("#"):
        m = _SCORE_DATE.search(lines[0])
        score_date = date.fromisoformat(m.group(1)) if m else None
        lines = lines[1:]
    scores: dict[str, tuple[float, float]] = {}
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if not reader.fieldnames or not {"cve", "epss", "percentile"} <= set(reader.fieldnames):
        raise FetchError("unexpected EPSS file format (missing cve/epss/percentile columns)")
    for row in reader:
        try:
            scores[row["cve"].strip().upper()] = (float(row["epss"]), float(row["percentile"]))
        except (ValueError, KeyError, AttributeError):
            continue
    if not scores:
        raise FetchError("EPSS file contained no scores")
    return score_date, scores


def apply_scores(db: Session, score_date: date | None, scores: dict[str, tuple[float, float]]) -> dict[str, int]:
    rows = db.execute(
        select(Vulnerability.id, Vulnerability.cve_id, Vulnerability.epss_score, Vulnerability.epss_percentile)
    ).all()
    changes = []
    scored = 0
    for vid, cve, old_score, old_pct in rows:
        s = scores.get(cve)
        if s is None:
            continue
        scored += 1
        if (old_score, old_pct) != s:
            changes.append({"id": vid, "epss_score": s[0], "epss_percentile": s[1], "epss_date": score_date})
    for i in range(0, len(changes), 2000):
        db.execute(update(Vulnerability), changes[i : i + 2000])
    return {"seen": len(rows), "scored": scored, "updated": len(changes)}


def collect_epss(db: Session, fetcher: Fetcher) -> dict[str, int]:
    res = fetcher.get(EPSS_URL)
    score_date, scores = parse_epss(res.content)
    stats = apply_scores(db, score_date, scores)  # also scores CVEs collected since the last file
    if score_date:
        set_state(db, STATE_KEY, score_date.isoformat())
    log.info("epss scores applied", extra={**stats, "score_date": str(score_date)})
    return stats
