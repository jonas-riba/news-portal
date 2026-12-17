"""Status of outside services (Microsoft, NinjaOne, Huntress, Bitwarden, Printix) from their public status pages.

The providers publish only the *current* state. The portal checks every few minutes and records each change
as a period, so uptime over 24 hours … 90 days is measured by the portal itself (app/servicestatus/store.py).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

# Normalised component states, from good to bad. "unknown" = the portal could not check.
SERVICE_STATES = ("operational", "maintenance", "degraded", "partial_outage", "major_outage", "unknown")


class ServiceProvider(Base):
    __tablename__ = "service_providers"

    key: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    page_url: Mapped[str] = mapped_column(String(500))
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(Text)
    # Current and recent incidents / maintenance as published by the provider (replaced on every check).
    incidents: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))


class ServiceComponent(Base):
    __tablename__ = "service_components"

    id: Mapped[int] = mapped_column(primary_key=True)
    provider_key: Mapped[str] = mapped_column(ForeignKey("service_providers.key", ondelete="CASCADE"), index=True)
    key: Mapped[str] = mapped_column(String(200))
    name: Mapped[str] = mapped_column(String(300))
    group_name: Mapped[str | None] = mapped_column(String(200))
    position: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(20))
    note: Mapped[str | None] = mapped_column(Text)
    status_since: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # No longer listed by the provider: kept for its history, hidden from the overview.
    retired: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))

    __table_args__ = (Index("uq_service_components_provider_key", "provider_key", "key", unique=True),)


class ServiceStatusPeriod(Base):
    """One stretch of time in one state. The open period (ended_at NULL) is the current state."""

    __tablename__ = "service_status_periods"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    component_id: Mapped[int] = mapped_column(ForeignKey("service_components.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(20))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (Index("ix_service_status_periods_component_started", "component_id", "started_at"),)
