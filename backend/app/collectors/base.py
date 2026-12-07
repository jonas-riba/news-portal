"""Common collector interface."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class CollectedItem:
    """One item as delivered by a source, before categorisation and dedup."""

    external_id: str
    title: str
    url: str
    published_at: datetime | None
    content_html: str = ""
    tags: list[str] = field(default_factory=list)


@dataclass
class CollectionResult:
    items: list[CollectedItem]
    not_modified: bool = False
    etag: str | None = None
    last_modified: str | None = None
    final_url: str | None = None
