"""Trends (daily metric snapshots) and per-user saved views."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

from sqlalchemy import Date, DateTime, ForeignKey, Index, String, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

SAVED_VIEW_PAGES = ("news", "security", "cyberattacks", "tenant")


class MetricSnapshot(Base):
    """The state of the portal's key counts on one day (local date); the last run of a day wins."""

    __tablename__ = "metric_snapshots"

    day: Mapped[date] = mapped_column(Date, primary_key=True)
    values: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    taken_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class SavedView(Base):
    """A named filter combination (the page's URL query) of one user."""

    __tablename__ = "saved_views"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    page: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(80))
    query: Mapped[str] = mapped_column(String(2000), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (Index("uq_saved_views_user_page_name", "user_id", "page", "name", unique=True),)
