"""RSS / Atom collector (feedparser)."""

from __future__ import annotations

import calendar
import logging
from datetime import UTC, datetime

import feedparser

from app.collectors.base import CollectedItem, CollectionResult
from app.collectors.http import Fetcher, FetchError

log = logging.getLogger(__name__)


def _entry_date(entry: feedparser.FeedParserDict) -> datetime | None:
    for key in ("published_parsed", "updated_parsed", "created_parsed"):
        value = entry.get(key)
        if value:
            return datetime.fromtimestamp(calendar.timegm(value), UTC)
    return None


def parse_feed(content: bytes) -> list[CollectedItem]:
    feed = feedparser.parse(content)
    if not feed.entries and (feed.bozo or not feed.get("version")):
        # An HTML error/login page parses as an "empty feed" — treat it as a failure, not as "0 new items".
        reason = feed.get("bozo_exception") or "no RSS/Atom structure found"
        raise FetchError(f"not a valid RSS/Atom feed: {reason}")
    items: list[CollectedItem] = []
    for entry in feed.entries:
        link = entry.get("link") or ""
        title = (entry.get("title") or "").strip()
        if not link or not title:
            continue
        content_html = ""
        if entry.get("content"):
            content_html = max((c.get("value", "") for c in entry.content), key=len)
        if len(entry.get("summary", "")) > len(content_html):
            content_html = entry.get("summary", "")
        tags = [t.get("term", "").strip() for t in entry.get("tags", []) if t.get("term")]
        items.append(
            CollectedItem(
                external_id=(entry.get("id") or link).strip(),
                title=title,
                url=link.strip(),
                published_at=_entry_date(entry),
                content_html=content_html,
                tags=tags,
            )
        )
    return items


def collect_rss(fetcher: Fetcher, url: str, etag: str | None, last_modified: str | None) -> CollectionResult:
    res = fetcher.get(url, etag=etag, last_modified=last_modified)
    if res.not_modified:
        return CollectionResult(items=[], not_modified=True, etag=etag, last_modified=last_modified, final_url=res.url)
    return CollectionResult(
        items=parse_feed(res.content), etag=res.etag, last_modified=res.last_modified, final_url=res.url
    )
