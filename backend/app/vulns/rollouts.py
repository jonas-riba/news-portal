"""Patch Tuesday checklist: per Microsoft release, one rollout task per affected monitored product.

Ticking a product off ("the update of 2026-Dec is rolled out to Windows 11") marks the release's CVEs as
*patched* once every affected product of that CVE is rolled out — a CVE that also affects a product still
waiting stays open. Unticking does not reopen CVEs (they may have been patched for other reasons); the
triage history shows what the rollout changed.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import PatchRollout, Vulnerability, VulnerabilityMatch, VulnerabilityTriage
from app.models.base import utcnow
from app.vulns.derive import MONTHS
from app.vulns.triage import HANDLED, set_triage

RELEVANT = ("confirmed", "potential")
REMIND_AFTER_DAYS = 7


def release_sort_key(release: str) -> tuple[int, int, str]:
    """'2026-Nov' or 'Nov-2026' → (2026, 11); unknown formats sort last. Ties keep a stable order."""
    year = month = 0
    for part in release.split("-"):
        if part.isdigit() and len(part) == 4:
            year = int(part)
        elif part[:3].title() in MONTHS and not month:
            month = MONTHS.index(part[:3].title()) + 1
    return (year, month, release)


def release_products(db: Session, release: str) -> dict[int, set[int]]:
    """product_id → ids of the release's CVEs that match it (confirmed or potential)."""
    rows = db.execute(
        select(VulnerabilityMatch.product_id, VulnerabilityMatch.vulnerability_id)
        .join(Vulnerability, Vulnerability.id == VulnerabilityMatch.vulnerability_id)
        .where(Vulnerability.msrc_release == release, VulnerabilityMatch.confidence.in_(RELEVANT))
    ).all()
    out: dict[int, set[int]] = defaultdict(set)
    for pid, vid in rows:
        out[pid].add(vid)
    return out


def rollouts(db: Session, release: str) -> dict[int, PatchRollout]:
    return {r.product_id: r for r in db.scalars(select(PatchRollout).where(PatchRollout.release == release)).all()}


def set_rollout(db: Session, release: str, product_id: int, done: bool, note: str, user_id: int | None) -> int:
    """Tick or untick one product. Returns how many CVEs were marked patched by this change."""
    row = db.scalar(select(PatchRollout).where(PatchRollout.release == release, PatchRollout.product_id == product_id))
    if not done:
        if row is not None:
            db.delete(row)
            db.flush()
        return 0
    if row is None:
        row = PatchRollout(release=release, product_id=product_id)
        db.add(row)
    row.done_at, row.done_by, row.note = utcnow(), user_id, note.strip()[:300]
    db.flush()

    per_product = release_products(db, release)
    done_ids = set(rollouts(db, release))
    candidates = per_product.get(product_id, set())
    products_of: dict[int, set[int]] = defaultdict(set)
    for pid, vids in per_product.items():
        for vid in vids & candidates:
            products_of[vid].add(pid)
    ready = [vid for vid in candidates if products_of[vid] <= done_ids]
    if not ready:
        return 0
    status = dict(
        db.execute(
            select(VulnerabilityTriage.vulnerability_id, VulnerabilityTriage.status).where(
                VulnerabilityTriage.vulnerability_id.in_(ready)
            )
        ).all()
    )
    patched = 0
    for v in db.scalars(select(Vulnerability).where(Vulnerability.id.in_(ready))).all():
        if status.get(v.id, "open") in HANDLED:
            continue
        set_triage(db, v, "patched", f"Patch Tuesday {release}: update rolled out", user_id)
        patched += 1
    db.flush()
    return patched


def release_dates(db: Session) -> dict[str, datetime | None]:
    """MSRC's first publication per release (as in the release list)."""
    rows = db.execute(
        select(Vulnerability.msrc_release, func.min(Vulnerability.source_data["msrc"]["published"].astext))
        .where(Vulnerability.msrc_release.is_not(None))
        .group_by(Vulnerability.msrc_release)
    ).all()
    out: dict[str, datetime | None] = {}
    for release, first in rows:
        try:
            when = datetime.fromisoformat(first.replace("Z", "+00:00")) if first else None
            out[release] = when.replace(tzinfo=UTC) if when and when.tzinfo is None else when  # MSRC: no offset
        except ValueError:
            out[release] = None
    return out


def pending_rollout(db: Session, now: datetime | None = None) -> dict | None:
    """The latest month's release that is older than REMIND_AFTER_DAYS and not rolled out to every affected
    product. MSRC sometimes has two documents for one month ("2026-Dec", "Dec-2026"); both are checked."""
    now = now or utcnow()
    dates = release_dates(db)
    if not dates:
        return None
    month = max(release_sort_key(r)[:2] for r in dates)
    for release in sorted((r for r in dates if release_sort_key(r)[:2] == month), key=release_sort_key, reverse=True):
        released = dates[release]
        if released is None or now - released < timedelta(days=REMIND_AFTER_DAYS):
            continue
        affected = set(release_products(db, release))
        missing = affected - set(rollouts(db, release))
        if missing:
            return {"release": release, "products": len(affected), "missing": len(missing), "released_at": released}
    return None
