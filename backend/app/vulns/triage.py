"""Triage: the administrator's decision per CVE (open / in progress / patched / not affected / risk accepted).

Decisions survive re-collection and re-matching. They are reopened automatically when the situation gets
worse than when the decision was made:
- any handled status: the CVE now matches a product that was not matched at decision time;
- "risk accepted": the CVE became known exploited (KEV / exploited) or its severity increased.
Every change — manual or automatic — is written to vulnerability_history (source "triage").
"""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Vulnerability, VulnerabilityHistory, VulnerabilityMatch, VulnerabilityTriage
from app.models.base import utcnow
from app.models.vuln import TRIAGE_STATUSES

log = logging.getLogger(__name__)

STATUSES = ("open", *TRIAGE_STATUSES)
HANDLED = ("patched", "not_affected", "risk_accepted")
_SEVERITY_RANK = {"unknown": 0, "none": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


def _matched_product_ids(db: Session, vulnerability_id: int) -> list[int]:
    return sorted(
        db.scalars(
            select(VulnerabilityMatch.product_id).where(
                VulnerabilityMatch.vulnerability_id == vulnerability_id,
                VulnerabilityMatch.confidence.in_(("confirmed", "potential")),
            )
        ).all()
    )


def snapshot(db: Session, v: Vulnerability) -> dict[str, Any]:
    return {
        "is_kev": v.is_kev,
        "exploited": v.exploited,
        "severity": v.severity,
        "product_ids": _matched_product_ids(db, v.id),
    }


def set_triage(
    db: Session, v: Vulnerability, status: str, note: str, user_id: int | None
) -> VulnerabilityTriage | None:
    """Set the decision for one CVE; "open" removes it. Returns the triage row (None when open)."""
    if status not in STATUSES:
        raise ValueError(f"status must be one of: {', '.join(STATUSES)}")
    note = note.strip()[:4000]
    row = db.get(VulnerabilityTriage, v.id)
    old_status, old_note = (row.status, row.note) if row else ("open", "")
    if (status, note) == (old_status, old_note if status != "open" else ""):
        return row
    if status == "open":
        if row is not None:
            db.delete(row)
        row = None
    else:
        if row is None:
            row = VulnerabilityTriage(vulnerability_id=v.id, status=status)
            db.add(row)
        row.status, row.note, row.updated_by, row.updated_at = status, note, user_id, utcnow()
        row.snapshot = snapshot(db, v)
    changes: dict[str, Any] = {"triage": {"old": old_status, "new": status}}
    if note and note != old_note:
        changes["note"] = note
    db.add(VulnerabilityHistory(vulnerability_id=v.id, source="triage", changes=changes))
    return row


def reopen_on_escalation(db: Session) -> dict[str, int]:
    """Reopen handled decisions whose situation got worse. Runs after matching in every collection run."""
    rows = db.execute(
        select(VulnerabilityTriage, Vulnerability)
        .join(Vulnerability, Vulnerability.id == VulnerabilityTriage.vulnerability_id)
        .where(VulnerabilityTriage.status.in_(HANDLED))
    ).all()
    reopened = 0
    for t, v in rows:
        snap = t.snapshot or {}
        reasons: list[str] = []
        new_products = set(_matched_product_ids(db, v.id)) - set(snap.get("product_ids") or [])
        if new_products:
            reasons.append("now also matches another monitored product")
        if t.status == "risk_accepted":
            if (v.is_kev and not snap.get("is_kev")) or (v.exploited and not snap.get("exploited")):
                reasons.append("now known to be exploited")
            if _SEVERITY_RANK.get(v.severity, 0) > _SEVERITY_RANK.get(snap.get("severity") or "unknown", 0):
                reasons.append(f"severity raised to {v.severity}")
        if not reasons:
            continue
        db.add(
            VulnerabilityHistory(
                vulnerability_id=v.id,
                source="triage",
                changes={"triage": {"old": t.status, "new": "open"}, "reopened": "; ".join(reasons)},
            )
        )
        db.delete(t)
        reopened += 1
    db.flush()
    if reopened:
        log.info("triage decisions reopened", extra={"count": reopened})
    return {"reopened": reopened}
