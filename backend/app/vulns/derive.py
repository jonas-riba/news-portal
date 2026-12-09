"""Derive the merged view of a vulnerability from its per-source data.

Precedence (documented so results are explainable):
- title:        MSRC title → KEV vulnerability name → first sentence of the NVD description
- description:  NVD description → MSRC description → KEV short description
- CVSS:         NVD primary metric (v4.0 → v3.1 → v3.0 → v2) → highest MSRC base score
- exploited:    KEV listing OR MSRC "Exploited: Yes" — independent of CVSS
- patch:        an MSRC vendor fix (KB / release notes) or an NVD reference tagged "Patch"
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

from app.news.text import is_web_url

TRACKED_FIELDS = (
    "title",
    "cvss_score",
    "severity",
    "exploited",
    "publicly_disclosed",
    "is_kev",
    "kev_due_date",
    "has_patch",
    "msrc_severity",
)

MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def release_id(msrc: dict[str, Any]) -> str | None:
    """MSRC release document id ("2026-Nov"); falls back to the month of first publication."""
    if not msrc:
        return None
    if msrc.get("release"):
        return str(msrc["release"])[:16]
    published = _dt(msrc.get("published"))
    return f"{published.year}-{MONTHS[published.month - 1]}" if published else None


MSRC_TO_SEVERITY = {"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}


def severity_from_score(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def _date(v: str | None) -> date | None:
    try:
        return date.fromisoformat(v) if v else None
    except ValueError:
        return None


def _dt(v: str | None) -> datetime | None:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        from datetime import UTC

        d = d.replace(tzinfo=UTC)
    return d


def derive(src: dict[str, Any]) -> dict[str, Any]:
    msrc, nvd, kev = src.get("msrc") or {}, src.get("nvd") or {}, src.get("kev") or {}
    out: dict[str, Any] = {}

    first_sentence = (nvd.get("description") or "").split(". ")[0][:200]
    out["title"] = msrc.get("title") or kev.get("name") or first_sentence or ""
    out["description"] = nvd.get("description") or msrc.get("description") or kev.get("description") or ""

    pubs = [d for d in (_dt(nvd.get("published")), _dt(msrc.get("published")), _dt(kev.get("date_added"))) if d]
    out["published_at"] = min(pubs) if pubs else None
    mods = [d for d in (_dt(nvd.get("last_modified")), _dt(msrc.get("last_modified"))) if d]
    out["last_modified_at"] = max(mods) if mods else None

    cvss = nvd.get("cvss") or msrc.get("cvss")
    out["cvss_score"] = cvss.get("score") if cvss else None
    out["cvss_vector"] = cvss.get("vector") if cvss else None
    out["cvss_version"] = cvss.get("version") if cvss else None
    out["msrc_severity"] = msrc.get("severity")
    out["severity"] = (
        severity_from_score(out["cvss_score"])
        or MSRC_TO_SEVERITY.get((msrc.get("severity") or "").lower())
        or "unknown"
    )
    out["impact"] = msrc.get("impact")
    out["msrc_release"] = release_id(msrc)
    out["cwes"] = sorted(set(nvd.get("cwes") or []) | set(msrc.get("cwes") or []) | set(kev.get("cwes") or []))

    out["is_kev"] = bool(kev)
    out["kev_date_added"] = _date(kev.get("date_added"))
    out["kev_due_date"] = _date(kev.get("due_date"))
    out["kev_ransomware"] = kev.get("ransomware")
    out["kev_required_action"] = kev.get("required_action")
    out["exploited"] = bool(kev) or bool(msrc.get("exploited"))
    out["publicly_disclosed"] = bool(msrc.get("publicly_disclosed"))

    patches = [{**p, "url": p.get("url") if is_web_url(p.get("url")) else None} for p in msrc.get("patches") or []]
    nvd_patch_refs = [r for r in nvd.get("references") or [] if "Patch" in (r.get("tags") or [])]
    out["patches"] = patches
    out["has_patch"] = bool(patches) or bool(nvd_patch_refs)
    out["mitigations"] = "\n\n".join(x for x in (msrc.get("mitigations"), kev.get("required_action")) if x)

    refs: list[dict[str, Any]] = []
    seen: set[str] = set()
    for r in [*(msrc.get("references") or []), *(nvd.get("references") or []), *(kev.get("references") or [])]:
        url = r.get("url")
        if is_web_url(url) and url not in seen:
            seen.add(url)
            refs.append(r)
    out["references"] = refs[:60]
    out["sources"] = sorted(k for k in ("msrc", "nvd", "kev") if src.get(k))
    return out
