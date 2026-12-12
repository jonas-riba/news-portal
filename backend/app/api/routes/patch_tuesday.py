"""/api/patch-tuesday — Microsoft's monthly security releases, seen through the inventory.

A release is an MSRC CVRF document ("2026-Nov"). Per release: what Microsoft fixed overall, which of
the monitored products are affected, the KB articles / fixed builds to deploy for them and how far the
triage of the relevant CVEs has progressed.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from app.api.deps import CurrentUser, DbDep
from app.models import PatchRollout, Product, Vulnerability, VulnerabilityMatch, VulnerabilityTriage
from app.models.identity import User
from app.vulns.matching import CompiledProduct
from app.vulns.rollouts import release_products, release_sort_key, rollouts, set_rollout
from app.vulns.triage import HANDLED

router = APIRouter(prefix="/api/patch-tuesday", tags=["patch-tuesday"])

RELEVANT = ("confirmed", "potential")
SEVERITY_ORDER = {"critical": 5, "high": 4, "medium": 3, "low": 2, "none": 1, "unknown": 0}


@router.get("")
def list_releases(_: CurrentUser, db: DbDep) -> list[dict[str, Any]]:
    relevant = select(VulnerabilityMatch.vulnerability_id).where(VulnerabilityMatch.confidence.in_(RELEVANT)).distinct()
    rows = db.execute(
        select(
            Vulnerability.msrc_release,
            func.count(),
            func.count().filter(Vulnerability.id.in_(relevant)),
            func.count().filter(Vulnerability.exploited.is_(True)),
            # MSRC's own first publication — NVD may list third-party CVEs (Chromium) months earlier.
            func.min(Vulnerability.source_data["msrc"]["published"].astext),
        )
        .where(Vulnerability.msrc_release.is_not(None))
        .group_by(Vulnerability.msrc_release)
    ).all()
    affected: dict[str, set[int]] = defaultdict(set)
    for r, pid in db.execute(
        select(Vulnerability.msrc_release, VulnerabilityMatch.product_id)
        .join(VulnerabilityMatch, VulnerabilityMatch.vulnerability_id == Vulnerability.id)
        .where(Vulnerability.msrc_release.is_not(None), VulnerabilityMatch.confidence.in_(RELEVANT))
        .distinct()
    ).all():
        affected[r].add(pid)
    done: dict[str, set[int]] = defaultdict(set)
    for r, pid in db.execute(select(PatchRollout.release, PatchRollout.product_id)).all():
        done[r].add(pid)
    out = [
        {
            "release": r,
            "total": total,
            "relevant": rel,
            "exploited": exp,
            "released_at": first,
            "products": len(affected[r]),
            "rolled_out": len(affected[r] & done[r]),
        }
        for r, total, rel, exp, first in rows
    ]
    return sorted(out, key=lambda x: release_sort_key(x["release"]), reverse=True)


def _max_severity(values: list[str]) -> str:
    return max(values, key=lambda s: SEVERITY_ORDER.get(s, 0), default="unknown")


@router.get("/{release}")
def get_release(release: str, _: CurrentUser, db: DbDep) -> dict[str, Any]:
    vulns = db.scalars(
        select(Vulnerability).options(selectinload(Vulnerability.affected)).where(Vulnerability.msrc_release == release)
    ).all()
    if not vulns:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Release not found")
    by_id = {v.id: v for v in vulns}
    matches = db.scalars(
        select(VulnerabilityMatch).where(
            VulnerabilityMatch.vulnerability_id.in_(by_id), VulnerabilityMatch.confidence.in_(RELEVANT)
        )
    ).all()
    triage = dict(
        db.execute(
            select(VulnerabilityTriage.vulnerability_id, VulnerabilityTriage.status).where(
                VulnerabilityTriage.vulnerability_id.in_(by_id)
            )
        ).all()
    )
    product_ids = {m.product_id for m in matches}
    products = {p.id: p for p in db.scalars(select(Product).where(Product.id.in_(product_ids))).all()}
    done = rollouts(db, release)
    users = dict(
        db.execute(select(User.id, User.username).where(User.id.in_({r.done_by for r in done.values()}))).all()
    )

    per_product: dict[int, dict[str, Any]] = defaultdict(
        lambda: {"cves": set(), "kbs": set(), "fixed_builds": set(), "confidence": set()}
    )
    for m in matches:
        entry = per_product[m.product_id]
        entry["cves"].add(m.vulnerability_id)
        entry["confidence"].add(m.confidence)
    for pid, entry in per_product.items():
        p = products.get(pid)
        if p is None:
            continue
        cp = CompiledProduct(p)
        for vid in entry["cves"]:
            for a in by_id[vid].affected:
                if a.source == "msrc" and a.product_name and any(rx.fullmatch(a.product_name) for _, rx in cp.msrc):
                    entry["kbs"].update(a.kb_articles or [])
                    if a.fixed_build:
                        entry["fixed_builds"].add(a.fixed_build)

    def status_of(vid: int) -> str:
        return triage.get(vid, "open")

    product_rows = []
    for pid, e in per_product.items():
        p = products.get(pid)
        if p is None:
            continue
        cves = [by_id[i] for i in e["cves"]]
        handled = sum(1 for v in cves if status_of(v.id) in HANDLED)
        product_rows.append(
            {
                "product_id": pid,
                "product_name": p.name,
                "cves": len(cves),
                "critical": sum(1 for v in cves if v.severity == "critical"),
                "exploited": sum(1 for v in cves if v.exploited),
                "max_severity": _max_severity([v.severity for v in cves]),
                "handled": handled,
                "in_progress": sum(1 for v in cves if status_of(v.id) == "in_progress"),
                "open": sum(1 for v in cves if status_of(v.id) == "open"),
                "confirmed": "confirmed" in e["confidence"],
                "kb_articles": sorted(e["kbs"])[:30],
                "fixed_builds": sorted(e["fixed_builds"])[:30],
                "rollout": (
                    {
                        "done_at": done[pid].done_at,
                        "done_by": users.get(done[pid].done_by),
                        "note": done[pid].note,
                    }
                    if pid in done
                    else None
                ),
            }
        )
    product_rows.sort(key=lambda r: (-r["exploited"], -r["critical"], -r["cves"], r["product_name"]))

    relevant_ids = {m.vulnerability_id for m in matches}
    names_by_vuln: dict[int, list[str]] = defaultdict(list)
    for m in matches:
        p = products.get(m.product_id)
        if p and p.name not in names_by_vuln[m.vulnerability_id]:
            names_by_vuln[m.vulnerability_id].append(p.name)
    relevant = sorted(
        (by_id[i] for i in relevant_ids),
        key=lambda v: (
            not v.exploited,
            -SEVERITY_ORDER.get(v.severity, 0),
            -(v.epss_score or 0),
            -(v.cvss_score or 0),
            v.cve_id,
        ),
    )
    released = sorted(str((v.source_data or {}).get("msrc", {}).get("published") or "") for v in vulns)
    released = [r for r in released if r]
    counts = defaultdict(int)
    for vid in relevant_ids:
        s = status_of(vid)
        counts["handled" if s in HANDLED else s] += 1
    return {
        "release": release,
        "released_at": released[0] if released else None,
        "totals": {
            "cves": len(vulns),
            "critical": sum(1 for v in vulns if v.severity == "critical"),
            "exploited": sum(1 for v in vulns if v.exploited),
            "publicly_disclosed": sum(1 for v in vulns if v.publicly_disclosed),
        },
        "relevant": {
            "cves": len(relevant_ids),
            "open": counts["open"],
            "in_progress": counts["in_progress"],
            "handled": counts["handled"],
            "exploited": sum(1 for i in relevant_ids if by_id[i].exploited),
            "critical": sum(1 for i in relevant_ids if by_id[i].severity == "critical"),
        },
        "products": product_rows,
        "checklist": {"products": len(product_rows), "rolled_out": sum(1 for r in product_rows if r["rollout"])},
        "vulnerabilities": [
            {
                "cve_id": v.cve_id,
                "title": v.title,
                "severity": v.severity,
                "cvss_score": v.cvss_score,
                "exploited": v.exploited,
                "is_kev": v.is_kev,
                "publicly_disclosed": v.publicly_disclosed,
                "epss_score": v.epss_score,
                "triage": status_of(v.id),
                "products": names_by_vuln[v.id],
            }
            for v in relevant[:300]
        ],
        "generated_at": datetime.now().astimezone(),
    }


class RolloutIn(BaseModel):
    done: bool
    note: str = Field(default="", max_length=300)


@router.put("/{release}/rollouts/{product_id}")
def update_rollout(release: str, product_id: int, body: RolloutIn, user: CurrentUser, db: DbDep) -> dict[str, Any]:
    """Tick (or untick) the rollout of a release to one product. CVEs whose affected products are all
    rolled out are marked patched."""
    if product_id not in release_products(db, release):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This product is not affected by the release")
    patched = set_rollout(db, release, product_id, body.done, body.note, user.id)
    db.commit()
    return {"release": release, "product_id": product_id, "done": body.done, "patched": patched}
