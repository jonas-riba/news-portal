"""Version hints: the newest *fixed* versions the sources know for a product's release lines.

Most matches stay "potential" because no deployed version is entered. Entering the build you run
lets matching confirm or rule out every CVE. These hints show, per release line, the latest fixed
build MSRC lists (with its KB) and the latest "fixed in" version from NVD ranges — if you are fully
patched, that is (at least) the version you run.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models import Product, Vulnerability, VulnerabilityAffected
from app.vulns.cpe import matches_pattern
from app.vulns.matching import CompiledProduct
from app.vulns.versions import compare, parse_version

MAX_LINES = 8


def _like_prefix(pattern: str) -> str:
    # "cpe:2.3:a:google:chrome" / "cpe:2.3:o:microsoft:windows_11*" → SQL LIKE prefix
    base = pattern.rstrip("*")
    return base.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def version_hints(db: Session, product: Product) -> dict[str, Any]:
    cp = CompiledProduct(product)
    msrc_lines: dict[tuple[int, ...], dict[str, Any]] = {}
    if cp.msrc:
        rows = db.execute(
            select(
                VulnerabilityAffected.product_name,
                VulnerabilityAffected.fixed_build,
                VulnerabilityAffected.kb_articles,
                Vulnerability.msrc_release,
                Vulnerability.published_at,
            )
            .join(Vulnerability, Vulnerability.id == VulnerabilityAffected.vulnerability_id)
            .where(VulnerabilityAffected.source == "msrc", VulnerabilityAffected.fixed_build.is_not(None))
        ).all()
        for name, fixed, kbs, release, published in rows:
            if not any(rx.fullmatch(name or "") for _, rx in cp.msrc):
                continue
            v = parse_version(fixed)
            if v is None or len(v) < 2:
                continue
            line = v[:-1]
            cur = msrc_lines.get(line)
            if cur is None or compare(v, cur["_v"]) > 0:
                msrc_lines[line] = {
                    "_v": v,
                    "line": ".".join(map(str, line)),
                    "latest_fixed": fixed,
                    "kb_articles": sorted(kbs or []),
                    "release": release,
                    "published_at": published,
                    "products": set(),
                }
            msrc_lines[line]["products"].add(name)
    msrc = sorted(msrc_lines.values(), key=lambda x: x["_v"], reverse=True)[:MAX_LINES]

    nvd_lines: dict[int, dict[str, Any]] = {}
    if cp.cpe_patterns:
        conds = [VulnerabilityAffected.cpe_criteria.like(_like_prefix(p), escape="\\") for p in cp.cpe_patterns]
        rows = db.execute(
            select(
                VulnerabilityAffected.cpe_criteria, VulnerabilityAffected.version_end_excluding, Vulnerability.cve_id
            )
            .join(Vulnerability, Vulnerability.id == VulnerabilityAffected.vulnerability_id)
            .where(
                VulnerabilityAffected.source == "nvd",
                VulnerabilityAffected.version_end_excluding.is_not(None),
                or_(*conds),
            )
        ).all()
        for crit, end, cve in rows:
            if not any(matches_pattern(crit, p) for p in cp.cpe_patterns):
                continue
            v = parse_version(end)
            if v is None:
                continue
            major = v[0]
            cur = nvd_lines.get(major)
            if cur is None or compare(v, cur["_v"]) > 0:
                nvd_lines[major] = {"_v": v, "line": str(major), "latest_fixed": end, "example_cve": cve, "cves": 0}
            nvd_lines[major]["cves"] += 1
    nvd = sorted(nvd_lines.values(), key=lambda x: x["_v"], reverse=True)[:MAX_LINES]

    def clean(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for x in items:
            x = {k: v for k, v in x.items() if k != "_v"}
            if "products" in x:
                x["products"] = sorted(x["products"])[:4]
            out.append(x)
        return out

    by_line: defaultdict[str, list[str]] = defaultdict(list)
    for d in product.deployed_versions or []:
        pv = parse_version(d)
        if pv:
            by_line[".".join(map(str, pv[:-1]))].append(d)
    return {"msrc": clean(msrc), "nvd": clean(nvd), "deployed_by_line": dict(by_line)}
