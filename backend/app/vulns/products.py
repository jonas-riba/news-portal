"""Product inventory: validation and seeding from config/products.yaml."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AppSetting, Product
from app.vulns.cpe import validate_pattern
from app.vulns.versions import parse_version

log = logging.getLogger(__name__)
SEEDED_PRODUCTS_SETTING = "seed.products.applied"


def clean_list(values: list[str] | None, max_len: int = 300) -> list[str]:
    out: list[str] = []
    for v in values or []:
        v = (v or "").strip()
        if v and v not in out:
            out.append(v[:max_len])
    return out


def validate_product(data: dict[str, Any]) -> None:
    if not (data.get("name") or "").strip():
        raise ValueError("Name is required.")
    bad = [p for p in data.get("cpe_patterns") or [] if not validate_pattern(p)]
    if bad:
        raise ValueError(f"Invalid CPE pattern(s): {', '.join(bad)} — expected cpe:2.3:<a|o|h>:<vendor>:<product>")
    bad = [v for v in data.get("deployed_versions") or [] if parse_version(v) is None]
    if bad:
        raise ValueError(f"Versions must contain numbers (e.g. 10.0.26100.4652): {', '.join(bad)}")
    if data.get("version_source") == "intune" and not data.get("intune_patterns"):
        raise ValueError("Versions from Intune need at least one Intune pattern, e.g. os:Windows or Google Chrome.")
    bad = [p for p in data.get("intune_patterns") or [] if p.startswith("os:") and not p[3:].strip()]
    if bad:
        raise ValueError("An os: pattern needs an operating system name, e.g. os:Windows.")


def default_seed_file() -> Path:
    here = Path(__file__).resolve()
    for candidate in (here.parents[3] / "config" / "products.yaml", Path("/app/config/products.yaml")):
        if candidate.is_file():
            return candidate
    return here.parents[3] / "config" / "products.yaml"


def seed_products(db: Session, path: Path | None = None) -> list[str]:
    path = path or default_seed_file()
    if not path.is_file():
        log.warning("product seed file not found", extra={"path": str(path)})
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    setting = db.get(AppSetting, SEEDED_PRODUCTS_SETTING)
    applied: list[str] = list(setting.value) if setting else []
    existing = set(db.scalars(select(Product.name)).all())
    added: list[str] = []
    for entry in data.get("products", []):
        name = entry["name"]
        if name in applied:
            continue
        fields = {
            "name": name,
            "vendor": entry.get("vendor") or "",
            "aliases": clean_list(entry.get("aliases")),
            "cpe_patterns": clean_list(entry.get("cpe_patterns")),
            "msrc_product_patterns": clean_list(entry.get("msrc_product_patterns")),
            "deployed_versions": clean_list(entry.get("deployed_versions"), 64),
            "is_cloud_service": bool(entry.get("is_cloud_service")),
            "notes": entry.get("notes") or "",
        }
        validate_product(fields)
        if name not in existing:
            db.add(Product(**fields, seeded=True))
            added.append(name)
        applied.append(name)
    if setting is None:
        db.add(AppSetting(key=SEEDED_PRODUCTS_SETTING, value=applied))
    else:
        setting.value = applied
    db.commit()
    if added:
        log.info("products seeded", extra={"products": ",".join(added)})
    return added
