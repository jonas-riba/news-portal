"""Turn collected items into articles: filter, categorise, deduplicate, insert or update."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.collectors.base import CollectedItem
from app.models import Article, Source
from app.models.base import utcnow
from app.news.categorize import classify, in_scope
from app.news.text import canonical_url, content_hash, html_to_text, is_web_url, normalize_title, summarize
from app.services.maintenance import retention_cutoff

log = logging.getLogger(__name__)

TITLE_DUPLICATE_WINDOW = timedelta(days=14)


@dataclass
class IngestCounts:
    seen: int = 0
    new: int = 0
    updated: int = 0
    duplicate: int = 0
    skipped: int = 0


def _skip(item: CollectedItem, source: Source, now: datetime, keep_after: datetime | None = None) -> bool:
    cfg = source.fetch_config or {}
    max_age = cfg.get("max_age_days")
    if max_age and item.published_at and item.published_at < now - timedelta(days=int(max_age)):
        return True
    if keep_after and item.published_at and item.published_at < keep_after:
        return True  # older than the retention period — it would be pruned again anyway
    title_prefixes = tuple(cfg.get("skip_title_prefixes") or ())
    if title_prefixes and item.title.strip().startswith(title_prefixes):
        return True  # e.g. heise's "heise-Angebot:" course adverts
    prefixes = tuple(cfg.get("skip_tag_prefixes") or ())
    # Skip only when *every* product tag is out of scope — mixed items are kept.
    if prefixes:
        product_tags = [t for t in item.tags if not _is_meta_tag(t)]
        if product_tags and all(t.startswith(prefixes) for t in product_tags):
            return True
    return False


_META_PREFIXES = (
    "Worldwide",
    "GCC",
    "DoD",
    "China",
    "Education",
    "Web",
    "Desktop",
    "Android",
    "iOS",
    "Mac",
    "Developer",
)
_META_EXACT = {"general availability", "preview", "in development", "rolling out", "launched", "cancelled"}


def _is_meta_tag(tag: str) -> bool:
    return tag.lower() in _META_EXACT or tag.startswith(_META_PREFIXES)


def _note_duplicate(existing: Article, source: Source, url: str) -> None:
    entry = {"source": source.key, "url": url}
    seen = existing.also_seen_in or []
    if existing.source_id != source.id and entry not in seen:
        existing.also_seen_in = [*seen, entry]


def ingest_items(db: Session, source: Source, items: list[CollectedItem], now: datetime | None = None) -> IngestCounts:
    now = now or utcnow()
    counts = IngestCounts()
    only_matching = bool((source.fetch_config or {}).get("only_matching"))
    keep_after = retention_cutoff(db, "articles", now)
    keep_fragment = source.kind == "learn_whatsnew"  # the anchor identifies the item on the page
    batch_urls: set[str] = set()
    existing_by_ext = {
        a.external_id: a for a in db.scalars(select(Article).where(Article.source_id == source.id)).all()
    }

    for item in items:
        counts.seen += 1
        if _skip(item, source, now, keep_after) or not is_web_url(item.url):
            counts.skipped += 1
            continue
        text = html_to_text(item.content_html)
        canon = canonical_url(item.url, keep_fragment=keep_fragment)
        if canon in batch_urls:
            counts.duplicate += 1
            continue
        batch_urls.add(canon)
        cls = classify(item.title, text, item.tags, list(source.default_categories or []))
        if only_matching and not in_scope(item.title, text, cls):
            counts.skipped += 1
            continue
        digest = content_hash(item.title, text, "|".join(sorted(item.tags)))
        fields = {
            "title": item.title[:1000],
            "normalized_title": normalize_title(item.title)[:1000],
            "url": item.url[:2000],
            "published_at": item.published_at,
            "summary": summarize(text),
            "content_text": text[:20000],
            "content_hash": digest,
            "source_tags": [t[:200] for t in item.tags][:50],
            "categories": cls.categories,
            "categorisation_confidence": cls.confidence,
            "relevance_score": cls.relevance,
            "importance": cls.importance,
        }

        existing = existing_by_ext.get(item.external_id)
        if existing is not None:
            if existing.content_hash != digest:
                for k, v in fields.items():
                    setattr(existing, k, v)
                existing.updated_at = now
                existing.content_changed_at = now
                counts.updated += 1
            continue

        same_url = db.scalar(select(Article).where(Article.canonical_url == canon))
        if same_url is not None:
            _note_duplicate(same_url, source, item.url)
            counts.duplicate += 1
            continue

        ref = item.published_at or now
        same_title = db.scalar(
            select(Article)
            .where(
                Article.normalized_title == fields["normalized_title"],
                Article.source_id != source.id,
                Article.published_at.between(ref - TITLE_DUPLICATE_WINDOW, ref + TITLE_DUPLICATE_WINDOW),
            )
            .limit(1)
        )
        if same_title is not None and len(fields["normalized_title"]) >= 20:
            _note_duplicate(same_title, source, item.url)
            counts.duplicate += 1
            continue

        article = Article(
            source_id=source.id,
            external_id=item.external_id[:1000],
            canonical_url=canon,
            collected_at=now,
            updated_at=now,
            **fields,
        )
        db.add(article)
        existing_by_ext[item.external_id] = article
        counts.new += 1
    db.flush()
    return counts
