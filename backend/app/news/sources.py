"""Source registry: seeding from config/sources.yaml and validation shared by API and seeding."""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AppSetting, Source
from app.models.news import SOURCE_KINDS, SOURCE_SECTIONS
from app.news.categorize import CATEGORIES

log = logging.getLogger(__name__)
SEEDED_KEYS_SETTING = "seed.sources.applied"
KEY_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")


def validate_source(
    key: str, kind: str, url: str, default_categories: list[str], fetch_config: dict[str, Any], section: str = "news"
) -> None:
    if not KEY_RE.match(key):
        raise ValueError("Key must be 2–63 characters: lowercase letters, digits and hyphens.")
    if kind not in SOURCE_KINDS:
        raise ValueError(f"Kind must be one of: {', '.join(SOURCE_KINDS)}.")
    if section not in SOURCE_SECTIONS:
        raise ValueError(f"Section must be one of: {', '.join(SOURCE_SECTIONS)}.")
    if section == "news" and kind not in ("rss", "learn_whatsnew"):
        raise ValueError("News sources must be RSS feeds or Learn “What's new” pages.")
    if section == "incidents" and kind not in ("rss", "hibp", "ransomware_live"):
        raise ValueError("Cyberattack sources must be RSS feeds, Have I Been Pwned or ransomware.live.")
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.netloc:
        raise ValueError("URL must be an absolute https:// URL.")
    unknown = [c for c in default_categories if c not in CATEGORIES]
    if unknown:
        raise ValueError(f"Unknown categories: {', '.join(unknown)}.")
    if not isinstance(fetch_config, dict):
        raise ValueError("fetch_config must be an object.")
    max_age = fetch_config.get("max_age_days")
    if max_age is not None and (not isinstance(max_age, int) or max_age < 1):
        raise ValueError("max_age_days must be a positive integer.")
    for name in ("skip_tag_prefixes", "skip_title_prefixes"):
        prefixes = fetch_config.get(name)
        if prefixes is not None and (not isinstance(prefixes, list) or not all(isinstance(p, str) for p in prefixes)):
            raise ValueError(f"{name} must be a list of strings.")
    if not isinstance(fetch_config.get("only_matching", False), bool):
        raise ValueError("only_matching must be true or false.")
    country = fetch_config.get("default_country")
    if country is not None and country not in ("CH", "DE", "AT"):
        raise ValueError("default_country must be CH, DE or AT.")


def default_seed_file() -> Path:
    here = Path(__file__).resolve()
    for candidate in (here.parents[3] / "config" / "sources.yaml", Path("/app/config/sources.yaml")):
        if candidate.is_file():
            return candidate
    return here.parents[3] / "config" / "sources.yaml"


def seed_sources(db: Session, path: Path | None = None) -> list[str]:
    """Insert sources whose key was never seeded before. Never touches existing or deleted sources."""
    path = path or default_seed_file()
    if not path.is_file():
        log.warning("source seed file not found", extra={"path": str(path)})
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    setting = db.get(AppSetting, SEEDED_KEYS_SETTING)
    applied: list[str] = list(setting.value) if setting else []
    existing = set(db.scalars(select(Source.key)).all())
    added: list[str] = []
    for entry in data.get("sources", []):
        key = entry["key"]
        if key in applied:
            continue
        cats = list(entry.get("default_categories") or [])
        cfg = dict(entry.get("fetch_config") or {})
        section = entry.get("section", "news")
        validate_source(key, entry["kind"], entry["url"], cats, cfg, section)
        if key not in existing:
            db.add(
                Source(
                    key=key,
                    name=entry["name"],
                    kind=entry["kind"],
                    section=section,
                    url=entry["url"],
                    default_categories=cats,
                    fetch_config=cfg,
                    seeded=True,
                )
            )
            added.append(key)
        applied.append(key)
    if setting is None:
        db.add(AppSetting(key=SEEDED_KEYS_SETTING, value=applied))
    else:
        setting.value = applied
    db.commit()
    if added:
        log.info("sources seeded", extra={"keys": ",".join(added)})
    return added
