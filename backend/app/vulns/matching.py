"""Match vulnerabilities against the product inventory.

Confidence levels (every match stores human-readable reasons):

confirmed    a structured identifier matches (NVD CPE or MSRC product name) AND
             - a deployed version lies in the affected range / below the fixed build, or
             - the product is a Microsoft cloud service that MSRC lists as affected
               (no customer version to check; Microsoft remediates server-side)
potential    a structured identifier matches, but versions cannot be checked
             (no deployed versions entered, or the source gives no version information)
unconfirmed  no structured identifier, only the product name/alias appears in the KEV
             vendor/product, title or description (limited to the last `text_match_days` days)

Microsoft Defender (optional, app/integrations/tenant.py): when Defender reports devices exposed to the
CVE for a software name that corresponds to the product ("windows_11" ~ "Windows 11"), the match is
confirmed by real devices — this takes precedence over version checks and also creates matches the
structured identifiers missed.

If deployed versions are known and all of them are outside the affected range / at or above
the fixed build, there is NO match: the installed versions are not vulnerable.

"Kept current" products (update_window_days, used only while no versions are entered): updates are
installed within that many days, so a CVE whose fix is older than the window is assumed fixed and does
not match. A fix released within the window, or no known fix, stays potential. The fix date is the
CVE's publication date (MSRC publishes CVE and update together; NVD "fixed in" ranges usually ship with
the advisory). A CVE published long before its fix appeared would be missed; such cases are rare and
they show up again as soon as versions are entered.
"""

from __future__ import annotations

import fnmatch
import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models import DeviceExposure, Product, Vulnerability, VulnerabilityAffected, VulnerabilityMatch
from app.models.base import utcnow
from app.vulns.cpe import matches_pattern, parse_cpe
from app.vulns.versions import compare, in_range, parse_version, same_line

log = logging.getLogger(__name__)


@dataclass
class MatchResult:
    confidence: str
    reasons: list[str]
    versions: list[str] = field(default_factory=list)


def _fix_known(nvd_hits: list, msrc_hits: list) -> bool:  # noqa: ANN001
    return any(a.version_end_excluding for a, _ in nvd_hits) or any(
        a.fixed_build or a.kb_articles for a, _ in msrc_hits
    )


class CompiledProduct:
    def __init__(self, p: Product) -> None:
        self.product = p
        self.cpe_patterns = list(p.cpe_patterns or [])
        self.msrc = [(pat, re.compile(fnmatch.translate(pat), re.I)) for pat in p.msrc_product_patterns or []]
        terms = sorted({t.strip() for t in [p.name, *(p.aliases or [])] if len(t.strip()) >= 4}, key=len, reverse=True)
        self.text = (
            re.compile(r"(?<!\w)(?:" + "|".join(re.escape(t) for t in terms) + r")(?!\w)", re.I) if terms else None
        )
        self.versions = [v for v in p.deployed_versions or [] if parse_version(v)]


def _nvd_version_check(a: VulnerabilityAffected, version: str) -> bool | None:
    cpe = parse_cpe(a.cpe_criteria or "")
    exact = cpe.version if cpe and cpe.version not in ("*", "-") else None
    return in_range(
        version,
        exact=exact,
        start_incl=a.version_start_including,
        start_excl=a.version_start_excluding,
        end_incl=a.version_end_including,
        end_excl=a.version_end_excluding,
    )


def defender_name_matches(defender_name: str, product: Product) -> bool:
    """'windows_11' ~ 'Windows 11', 'chrome' ~ 'Google Chrome' (token containment, case-insensitive)."""
    d = re.sub(r"[^a-z0-9]+", " ", defender_name.lower()).strip()
    if not d:
        return False
    for name in [product.name, *(product.aliases or [])]:
        n = re.sub(r"[^a-z0-9]+", " ", name.lower()).strip()
        if n and (f" {d} " in f" {n} " or f" {n} " in f" {d} "):
            return True
    return False


def _defender(exposure: DeviceExposure | None, cp: CompiledProduct) -> MatchResult | None:
    if exposure is None:
        return None
    hits = [e for e in exposure.products or [] if defender_name_matches(str(e.get("name") or ""), cp.product)]
    if not hits:
        return None
    devices = sum(int(e.get("devices") or 0) for e in hits)
    versions = sorted({v for e in hits for v in e.get("versions") or []})[:10]
    names = ", ".join(sorted({str(e.get("name")) for e in hits}))
    reasons = [f"Microsoft Defender reports {devices} exposed device{'s' if devices != 1 else ''} ({names})"]
    if exposure.fixing_kbs:
        reasons.append(f"fixed by {', '.join(exposure.fixing_kbs[:3])}")
    return MatchResult("confirmed", reasons, versions)


def match_one(
    v: Vulnerability,
    cp: CompiledProduct,
    *,
    text_cutoff: datetime,
    exposure: DeviceExposure | None = None,
    now: datetime | None = None,
) -> MatchResult | None:
    defender = _defender(exposure, cp)
    if defender is not None:
        return defender
    p = cp.product
    nvd_hits = [
        (a, pat)
        for a in v.affected
        if a.source == "nvd" and a.cpe_criteria
        for pat in cp.cpe_patterns
        if matches_pattern(a.cpe_criteria, pat)
    ]
    msrc_hits = [
        (a, pat)
        for a in v.affected
        if a.source == "msrc" and a.product_name
        for pat, rx in cp.msrc
        if rx.fullmatch(a.product_name)
    ]

    if nvd_hits or msrc_hits:
        reasons = [f"NVD CPE {a.cpe_criteria} matches {pat}" for a, pat in nvd_hits[:3]]
        reasons += [f"MSRC lists “{a.product_name}” (pattern {pat})" for a, pat in msrc_hits[:3]]
        if cp.versions:
            affected_versions: list[str] = []
            evaluated = False
            for version in cp.versions:
                for a, _ in nvd_hits:
                    r = _nvd_version_check(a, version)
                    if r is not None:
                        evaluated = True
                        if r and version not in affected_versions:
                            affected_versions.append(version)
                            reasons.append(f"deployed {version} is within the NVD affected range")
                for a, _ in msrc_hits:
                    if a.fixed_build and same_line(version, a.fixed_build):
                        evaluated = True
                        fb, dv = parse_version(a.fixed_build), parse_version(version)
                        if fb and dv and compare(dv, fb) < 0 and version not in affected_versions:
                            affected_versions.append(version)
                            kb = f" ({', '.join(a.kb_articles)})" if a.kb_articles else ""
                            reasons.append(f"deployed {version} is below the fixed build {a.fixed_build}{kb}")
            if affected_versions:
                return MatchResult("confirmed", reasons, affected_versions)
            if evaluated:
                return None  # all deployed versions are outside the affected range → not vulnerable
            reasons.append("the affected versions could not be compared with the deployed versions")
            return MatchResult("potential", reasons)
        if p.is_cloud_service and msrc_hits:
            reasons.append("Microsoft cloud service listed as affected (remediated by Microsoft)")
            return MatchResult("confirmed", reasons)
        window = p.update_window_days
        if window:
            if not _fix_known(nvd_hits, msrc_hits):
                reasons.append(f"kept current (updates within {window} days), but no fixed version is known yet")
                return MatchResult("potential", reasons)
            age = ((now or utcnow()) - v.published_at).days if v.published_at else 0
            if age > window:
                return None  # the fix is older than the update window → assumed installed
            reasons.append(
                f"update released {age} day{'s' if age != 1 else ''} ago — kept current within {window} days; "
                "check that it is installed"
            )
            return MatchResult("potential", reasons)
        reasons.append("no deployed versions entered — add them to the product to confirm or rule out")
        return MatchResult("potential", reasons)

    if cp.text is None:
        return None
    when = v.published_at or (
        datetime.combine(v.kev_date_added, datetime.min.time(), UTC) if v.kev_date_added else None
    )
    if when is None or when < text_cutoff:
        return None
    kev = (v.source_data or {}).get("kev") or {}
    haystack = " ".join([kev.get("vendor", ""), kev.get("product", ""), v.title or "", (v.description or "")[:1500]])
    m = cp.text.search(haystack)
    if m:
        return MatchResult(
            "unconfirmed", [f"name “{m.group(0)}” appears in the advisory text — no structured product identifier"]
        )
    return None


def rematch(
    db: Session,
    *,
    product_ids: list[int] | None = None,
    vulnerability_ids: list[int] | None = None,
    text_match_days: int = 365,
) -> dict[str, int]:
    """Recompute matches. Limits to the given products and/or vulnerabilities when provided."""
    pq = select(Product).where(Product.enabled.is_(True))
    if product_ids is not None:
        pq = pq.where(Product.id.in_(product_ids))
    products = [CompiledProduct(p) for p in db.scalars(pq).all()]
    vq = select(Vulnerability).options(selectinload(Vulnerability.affected))
    if vulnerability_ids is not None:
        vq = vq.where(Vulnerability.id.in_(vulnerability_ids))

    mq = select(VulnerabilityMatch)
    if product_ids is not None:
        mq = mq.where(VulnerabilityMatch.product_id.in_(product_ids))
    if vulnerability_ids is not None:
        mq = mq.where(VulnerabilityMatch.vulnerability_id.in_(vulnerability_ids))
    existing = {(m.vulnerability_id, m.product_id): m for m in db.scalars(mq).all()}

    exposures = {e.cve_id: e for e in db.scalars(select(DeviceExposure)).all()}
    cutoff = utcnow() - timedelta(days=text_match_days)
    now = utcnow()
    stats = {"confirmed": 0, "potential": 0, "unconfirmed": 0, "removed": 0}
    seen: set[tuple[int, int]] = set()
    for v in db.scalars(vq).yield_per(500):
        for cp in products:
            r = match_one(v, cp, text_cutoff=cutoff, exposure=exposures.get(v.cve_id), now=now)
            if r is None:
                continue
            key = (v.id, cp.product.id)
            seen.add(key)
            stats[r.confidence] += 1
            m = existing.get(key)
            if m is None:
                db.add(
                    VulnerabilityMatch(
                        vulnerability_id=v.id,
                        product_id=cp.product.id,
                        confidence=r.confidence,
                        reasons=r.reasons,
                        matched_versions=r.versions,
                    )
                )
            elif (m.confidence, m.reasons, list(m.matched_versions or [])) != (r.confidence, r.reasons, r.versions):
                m.confidence, m.reasons, m.matched_versions, m.updated_at = r.confidence, r.reasons, r.versions, now
    # Products that were disabled (or are out of scope of this call) keep their matches only if checked.
    checked_products = {cp.product.id for cp in products}
    for key, m in existing.items():
        if key not in seen and (key[1] in checked_products or product_ids is None):
            db.delete(m)
            stats["removed"] += 1
    db.flush()
    log.info("vulnerability matching finished", extra=stats)
    return stats
