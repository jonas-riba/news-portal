"""Collector for Microsoft Learn "What's new" pages (e.g. learn.microsoft.com/intune/whats-new).

Page structure (verified Dec 2026):
    h2  "Week of November 16, 2026 (Service release 2611)"   → publication date
    h3  "App management"                                       → area (becomes a tag)
    h4  id="feature-anchor"  "Feature title"                    → one item, URL = page#anchor
    …paragraphs until the next heading                          → item content
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from bs4 import BeautifulSoup, Tag

from app.collectors.base import CollectedItem, CollectionResult
from app.collectors.http import Fetcher, FetchError

_WEEK = re.compile(r"Week of\s+([A-Z][a-z]+ \d{1,2},? \d{4})")


def _parse_week(text: str) -> datetime | None:
    m = _WEEK.search(text)
    if not m:
        return None
    raw = m.group(1).replace(",", "")
    try:
        return datetime.strptime(raw, "%B %d %Y").replace(tzinfo=UTC)
    except ValueError:
        return None


def parse_whatsnew(html: str, page_url: str) -> list[CollectedItem]:
    soup = BeautifulSoup(html, "html.parser")
    root = soup.find("main") or soup
    page = page_url.split("#", 1)[0]
    items: list[CollectedItem] = []
    week: datetime | None = None
    week_label = ""
    area = ""
    current: CollectedItem | None = None
    body: list[str] = []

    def flush() -> None:
        nonlocal current, body
        if current is not None:
            current.content_html = "".join(body)
            items.append(current)
        current, body = None, []

    for node in root.find_all(["h2", "h3", "h4", "p", "ul", "ol", "table", "div"], recursive=True):
        if not isinstance(node, Tag):
            continue
        name = node.name
        if name == "h2":
            flush()
            parsed = _parse_week(node.get_text(" ", strip=True))
            week, week_label = (parsed, node.get_text(" ", strip=True)) if parsed else (None, "")
            area = ""
        elif name == "h3":
            flush()
            area = node.get_text(" ", strip=True)
        elif name == "h4":
            flush()
            anchor = node.get("id")
            if week is None or not anchor:
                continue  # e.g. "In this article", notices outside a dated week
            title = node.get_text(" ", strip=True)
            tags = [t for t in (area, week_label) if t]
            current = CollectedItem(
                external_id=f"{page}#{anchor}",
                title=title,
                url=f"{page}#{anchor}",
                published_at=week,
                tags=tags,
            )
        elif (
            current is not None
            and name in ("p", "ul", "ol", "table")
            and node.find_parent(["ul", "ol", "table"]) is None
        ):
            body.append(str(node))
        elif current is not None and name == "div" and "alert" in (node.get("class") or []):
            body.append(str(node))  # "Important" / "Note" callouts
    flush()
    return items


def collect_learn_whatsnew(fetcher: Fetcher, url: str, etag: str | None, last_modified: str | None) -> CollectionResult:
    res = fetcher.get(url, etag=etag, last_modified=last_modified)
    if res.not_modified:
        return CollectionResult(items=[], not_modified=True, etag=etag, last_modified=last_modified, final_url=res.url)
    items = parse_whatsnew(res.content.decode("utf-8", errors="replace"), url)
    if not items:
        raise FetchError("no dated items found — the page layout may have changed")
    return CollectionResult(items=items, etag=res.etag, last_modified=res.last_modified, final_url=res.url)
