"""News: source registry, articles and per-user article state."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, func, text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base

SOURCE_KINDS = ("rss", "learn_whatsnew", "hibp", "ransomware_live")
SOURCE_SECTIONS = ("news", "incidents")
IMPORTANCE_LEVELS = ("low", "normal", "high", "critical")


class Source(Base):
    __tablename__ = "sources"

    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(32))
    # Which part of the portal the source feeds: Microsoft news or the cyberattack overview.
    section: Mapped[str] = mapped_column(String(16), default="news", server_default="news", index=True)
    url: Mapped[str] = mapped_column(String(1000))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))
    # Categories every item of this source belongs to (e.g. the Intune blog → intune).
    default_categories: Mapped[list[str]] = mapped_column(ARRAY(String(64)), default=list, server_default="{}")
    # Collector options, e.g. {"max_age_days": 90}.
    fetch_config: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default=text("'{}'::jsonb"))
    # Conditional GET state.
    etag: Mapped[str | None] = mapped_column(String(500))
    last_modified: Mapped[str | None] = mapped_column(String(200))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    last_error_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_item_count: Mapped[int | None] = mapped_column(Integer)
    seeded: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class Article(Base):
    __tablename__ = "articles"

    id: Mapped[int] = mapped_column(primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"), index=True)
    # Stable id within the source (RSS guid, roadmap id, page anchor).
    external_id: Mapped[str] = mapped_column(String(1000))
    title: Mapped[str] = mapped_column(String(1000))
    normalized_title: Mapped[str] = mapped_column(String(1000))
    url: Mapped[str] = mapped_column(String(2000))
    canonical_url: Mapped[str] = mapped_column(String(2000), unique=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # Set when an existing item's content changed after it was first collected.
    content_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    summary: Mapped[str] = mapped_column(Text, default="")
    # Optional abstractive summary by Claude (AI_SUMMARIES, public article text only); labelled in the UI.
    ai_summary: Mapped[str | None] = mapped_column(Text)
    ai_summarized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    content_text: Mapped[str] = mapped_column(Text, default="")
    content_hash: Mapped[str] = mapped_column(String(64))
    source_tags: Mapped[list[str]] = mapped_column(ARRAY(String(200)), default=list, server_default="{}")
    categories: Mapped[list[str]] = mapped_column(ARRAY(String(64)), default=list, server_default="{}")
    categorisation_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    relevance_score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    importance: Mapped[str] = mapped_column(String(16), default="normal")
    # Other sources that published the same story (title-level duplicates).
    also_seen_in: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))

    source: Mapped[Source] = relationship()

    __table_args__ = (
        Index("uq_articles_source_external", "source_id", "external_id", unique=True),
        Index("ix_articles_normalized_title", "normalized_title"),
        Index("ix_articles_categories", "categories", postgresql_using="gin"),
    )


class ArticleUserState(Base):
    __tablename__ = "article_user_state"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    article_id: Mapped[int] = mapped_column(ForeignKey("articles.id", ondelete="CASCADE"), primary_key=True)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    is_bookmarked: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    bookmarked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
