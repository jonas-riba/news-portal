"""Upsert one source's view of a CVE, recompute the merged record and keep change history."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import Vulnerability, VulnerabilityAffected, VulnerabilityHistory
from app.models.base import utcnow
from app.vulns.derive import TRACKED_FIELDS, derive


@dataclass
class UpsertCounts:
    seen: int = 0
    new: int = 0
    updated: int = 0
    skipped: int = 0
    changed_ids: set[int] = field(default_factory=set)


def _jsonable(v: Any) -> Any:
    if isinstance(v, (date, datetime)):
        return v.isoformat()
    return v


def upsert_view(
    db: Session,
    cve_id: str,
    source: str,
    view: dict[str, Any] | None,
    affected: list[dict[str, Any]] | None = None,
    *,
    allow_create: bool = True,
    counts: UpsertCounts | None = None,
) -> Vulnerability | None:
    """Set (or with view=None remove) one source's data for a CVE.

    `affected` replaces all affected statements of that source when given.
    Returns the vulnerability, or None if it does not exist and creation is not allowed.
    """
    counts = counts or UpsertCounts()
    counts.seen += 1
    cve_id = cve_id.strip().upper()
    vuln = db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve_id))
    created = False
    if vuln is None:
        if view is None or not allow_create:
            counts.skipped += 1
            return None
        vuln = Vulnerability(cve_id=cve_id, source_data={})
        db.add(vuln)
        created = True

    old = {f: getattr(vuln, f, None) for f in TRACKED_FIELDS}
    data = dict(vuln.source_data or {})
    if view is None:
        if source not in data:
            return vuln
        data.pop(source)
    else:
        if not created and data.get(source) == view:
            return vuln  # identical (views include their affected statements) — nothing to do
        data[source] = view
    vuln.source_data = data
    for k, v in derive(data).items():
        setattr(vuln, k, v)
    vuln.updated_at = utcnow()
    db.flush()

    if affected is not None:
        db.execute(
            delete(VulnerabilityAffected).where(
                VulnerabilityAffected.vulnerability_id == vuln.id, VulnerabilityAffected.source == source
            )
        )
        for a in affected:
            db.add(VulnerabilityAffected(vulnerability_id=vuln.id, source=source, **a))

    if created:
        db.add(VulnerabilityHistory(vulnerability_id=vuln.id, source=source, changes={"created": True}))
        counts.new += 1
        counts.changed_ids.add(vuln.id)
    else:
        changes = {
            f: {"old": _jsonable(old[f]), "new": _jsonable(getattr(vuln, f))}
            for f in TRACKED_FIELDS
            if old[f] != getattr(vuln, f)
        }
        if changes:
            db.add(VulnerabilityHistory(vulnerability_id=vuln.id, source=source, changes=changes))
        counts.updated += 1
        counts.changed_ids.add(vuln.id)
    return vuln
