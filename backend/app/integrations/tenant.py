"""Collection steps for the own Microsoft 365 tenant (all read-only, all optional).

- Service health issues and Message center posts  → tenant_items
- Intune: device OS builds / detected app versions  → products.deployed_versions (products set to "intune")
- Defender Vulnerability Management: exposed devices per CVE → device_exposure (used by matching)

Switches live in app_settings["integrations"]; a step only runs when the app registration is configured
(MS_TENANT_ID / MS_CLIENT_ID / MS_CLIENT_SECRET) and its switch is on.
"""

from __future__ import annotations

import fnmatch
import logging
import re
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.integrations.microsoft import MicrosoftClient
from app.models import AppSetting, DeviceExposure, Product, TenantItem
from app.models.base import utcnow
from app.news.text import html_to_text, summarize
from app.vulns.version_hints import version_hints
from app.vulns.versions import parse_version

log = logging.getLogger(__name__)

KEY = "integrations"
DEFAULTS: dict[str, bool] = {"service_health": True, "message_center": True, "intune_versions": True, "defender": False}
MAX_VERSIONS = 50
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def load_switches(db: Session) -> dict[str, bool]:
    row = db.get(AppSetting, KEY)
    stored = row.value if row and isinstance(row.value, dict) else {}
    return {k: bool(stored.get(k, v)) for k, v in DEFAULTS.items()}


def save_switches(db: Session, data: dict[str, Any], user_id: int | None) -> dict[str, bool]:
    cur = load_switches(db)
    for k in DEFAULTS:
        if k in data:
            if not isinstance(data[k], bool):
                raise ValueError(f"{k} must be true or false")
            cur[k] = data[k]
    row = db.get(AppSetting, KEY)
    if row is None:
        db.add(AppSetting(key=KEY, value=cur, updated_by=user_id))
    else:
        row.value, row.updated_by = cur, user_id
    return cur


def _dt(v: Any) -> datetime | None:
    if not v or not isinstance(v, str):
        return None
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None


def _upsert(db: Session, kind: str, values: dict[str, Any], existing: dict[str, TenantItem], now: datetime) -> str:
    ext = values["external_id"]
    item = existing.get(ext)
    if item is None:
        db.add(TenantItem(kind=kind, first_seen_at=now, updated_at=now, **values))
        return "new"
    changed = any(getattr(item, k) != v for k, v in values.items())
    if changed:
        for k, v in values.items():
            setattr(item, k, v)
        item.updated_at = now
        return "updated"
    return "unchanged"


def parse_issue(raw: dict[str, Any]) -> dict[str, Any] | None:
    ext = str(raw.get("id") or "")[:64]
    if not ext:
        return None
    posts = sorted(
        (p for p in raw.get("posts") or [] if isinstance(p, dict)), key=lambda p: p.get("createdDateTime") or ""
    )
    latest = html_to_text((posts[-1].get("description") or {}).get("content") or "") if posts else ""
    impact = str(raw.get("impactDescription") or "")
    return {
        "external_id": ext,
        "title": str(raw.get("title") or ext)[:1000],
        "services": [str(raw["service"])[:200]] if raw.get("service") else [],
        "category": (str(raw.get("classification")) or None) if raw.get("classification") else None,
        "severity": None,
        "status": str(raw.get("status"))[:64] if raw.get("status") else None,
        "feature": str(raw.get("feature"))[:300] if raw.get("feature") else None,
        "is_major_change": False,
        "is_resolved": bool(raw.get("isResolved")),
        "action_required_by": None,
        "start_at": _dt(raw.get("startDateTime")),
        "end_at": _dt(raw.get("endDateTime")),
        "last_modified_at": _dt(raw.get("lastModifiedDateTime")),
        "summary": summarize(impact or latest, 400),
        "body_text": latest[:20000],
        "tags": [],
    }


def parse_message(raw: dict[str, Any]) -> dict[str, Any] | None:
    ext = str(raw.get("id") or "")[:64]
    if not ext:
        return None
    body = html_to_text((raw.get("body") or {}).get("content") or "")
    return {
        "external_id": ext,
        "title": str(raw.get("title") or ext)[:1000],
        "services": [str(s)[:200] for s in raw.get("services") or []][:20],
        "category": str(raw.get("category"))[:64] if raw.get("category") else None,
        "severity": str(raw.get("severity"))[:32] if raw.get("severity") else None,
        "status": None,
        "feature": None,
        "is_major_change": bool(raw.get("isMajorChange")),
        "is_resolved": False,
        "action_required_by": _dt(raw.get("actionRequiredByDateTime")),
        "start_at": _dt(raw.get("startDateTime")),
        "end_at": _dt(raw.get("endDateTime")),
        "last_modified_at": _dt(raw.get("lastModifiedDateTime")),
        "summary": summarize(body, 400),
        "body_text": body[:20000],
        "tags": [str(t)[:200] for t in raw.get("tags") or []][:20],
    }


def sync_service_announcements(
    db: Session, client: MicrosoftClient, *, issues: bool, messages: bool, now: datetime | None = None
) -> dict[str, int]:
    now = now or utcnow()
    stats = {"seen": 0, "new": 0, "updated": 0}
    for kind, enabled, path, parse in (
        ("issue", issues, "/admin/serviceAnnouncement/issues", parse_issue),
        ("message", messages, "/admin/serviceAnnouncement/messages", parse_message),
    ):
        if not enabled:
            continue
        raw_items = client.graph(path, max_pages=60)
        existing = {i.external_id: i for i in db.scalars(select(TenantItem).where(TenantItem.kind == kind)).all()}
        seen: set[str] = set()
        for raw in raw_items:
            values = parse(raw)
            if values is None or values["external_id"] in seen:
                continue
            seen.add(values["external_id"])
            stats["seen"] += 1
            r = _upsert(db, kind, values, existing, now)
            if r in stats:
                stats[r] += 1
        db.flush()
    return stats


def _lines_for(db: Session, product: Product) -> set[str]:
    """Release lines (all but the last build part) known from MSRC for this product, e.g. {"10.0.26100"}."""
    if not product.msrc_product_patterns:
        return set()
    return {h["line"] for h in version_hints(db, product)["msrc"]}


def sync_intune_versions(db: Session, client: MicrosoftClient, now: datetime | None = None) -> dict[str, int]:
    now = now or utcnow()
    products = db.scalars(select(Product).where(Product.enabled.is_(True), Product.version_source == "intune")).all()
    stats = {"seen": 0, "products": 0, "updated": 0}
    if not products:
        return stats
    need_os = any(p.startswith("os:") for pr in products for p in pr.intune_patterns or [])
    need_apps = any(not p.startswith("os:") for pr in products for p in pr.intune_patterns or [])
    devices = (
        client.graph("/deviceManagement/managedDevices", {"$select": "operatingSystem,osVersion"}, max_pages=200)
        if need_os
        else []
    )
    apps = (
        client.graph("/deviceManagement/detectedApps", {"$select": "displayName,version,deviceCount"}, max_pages=200)
        if need_apps
        else []
    )
    stats["seen"] = len(devices) + len(apps)
    for product in products:
        counts: Counter[str] = Counter()
        lines = _lines_for(db, product)
        for pattern in product.intune_patterns or []:
            if pattern.startswith("os:"):
                os_name = pattern[3:].strip().lower()
                for d in devices:
                    version = str(d.get("osVersion") or "").strip()
                    if str(d.get("operatingSystem") or "").lower() != os_name or not parse_version(version):
                        continue
                    if lines and ".".join(version.split(".")[:-1]) not in lines:
                        continue  # e.g. a Windows 10 build for the "Windows 11 24H2" product
                    counts[version] += 1
            else:
                rx = re.compile(fnmatch.translate(pattern), re.I)
                for a in apps:
                    version = str(a.get("version") or "").strip()
                    if rx.fullmatch(str(a.get("displayName") or "")) and parse_version(version):
                        counts[version] += int(a.get("deviceCount") or 0) or 1
        top = [v for v, _ in counts.most_common(MAX_VERSIONS)]
        top.sort(key=lambda v: parse_version(v) or (), reverse=True)
        stats["products"] += 1
        if list(product.deployed_versions or []) != top or (product.version_devices or {}) != {
            v: counts[v] for v in top
        }:
            stats["updated"] += 1
        product.deployed_versions = top
        product.version_devices = {v: counts[v] for v in top}
        product.versions_synced_at = now
    db.flush()
    return stats


def sync_defender(db: Session, client: MicrosoftClient, now: datetime | None = None) -> dict[str, int]:
    """Replace device_exposure with Defender's current machine × CVE list."""
    now = now or utcnow()
    rows = client.defender("/vulnerabilities/machinesVulnerabilities", max_pages=300)
    machines: defaultdict[str, set[str]] = defaultdict(set)
    products: defaultdict[str, dict[tuple[str, str], dict[str, Any]]] = defaultdict(dict)
    kbs: defaultdict[str, set[str]] = defaultdict(set)
    for r in rows:
        cve = str(r.get("cveId") or "").upper()
        if not _CVE.match(cve):
            continue
        machine = str(r.get("machineId") or "")
        machines[cve].add(machine)
        key = (str(r.get("productName") or "")[:100], str(r.get("productVendor") or "")[:100])
        entry = products[cve].setdefault(key, {"name": key[0], "vendor": key[1], "versions": set(), "machines": set()})
        if r.get("productVersion"):
            entry["versions"].add(str(r["productVersion"])[:64])
        entry["machines"].add(machine)
        if r.get("fixingKbId"):
            kb = str(r["fixingKbId"])
            kbs[cve].add(kb if kb.upper().startswith("KB") else f"KB{kb}")
    db.execute(delete(DeviceExposure))
    for cve, ms in machines.items():
        plist = [
            {
                "name": e["name"],
                "vendor": e["vendor"],
                "versions": sorted(e["versions"], key=lambda v: parse_version(v) or ())[:10],
                "devices": len(e["machines"]),
            }
            for e in sorted(products[cve].values(), key=lambda e: -len(e["machines"]))
        ][:10]
        db.add(
            DeviceExposure(
                cve_id=cve, devices=len(ms), products=plist, fixing_kbs=sorted(kbs[cve])[:10], updated_at=now
            )
        )
    db.flush()
    return {"seen": len(rows), "cves": len(machines), "devices": len({m for ms in machines.values() for m in ms})}
