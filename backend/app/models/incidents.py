"""Cyberattack / breach incidents: verified breaches, ransomware leak-site claims, news reports."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, DateTime, ForeignKey, Index, String, Text, func, text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

INCIDENT_KINDS = ("breach", "ransomware", "attack")
# verified = confirmed by the source (HIBP), claimed = asserted by the attackers (leak site, unverified),
# reported = covered by journalism, unverified = listed by the source without verification.
VERIFICATION = ("verified", "claimed", "reported", "unverified")


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id", ondelete="CASCADE"), index=True)
    external_id: Mapped[str] = mapped_column(String(1000))
    kind: Mapped[str] = mapped_column(String(16), index=True)
    verification: Mapped[str] = mapped_column(String(16))
    organisation: Mapped[str | None] = mapped_column(String(500))
    domain: Mapped[str | None] = mapped_column(String(300))
    title: Mapped[str] = mapped_column(String(1000))
    summary: Mapped[str] = mapped_column(Text, default="")
    url: Mapped[str] = mapped_column(String(2000))
    # When the attack/breach happened (if known) and when it became public.
    occurred_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    disclosed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    country: Mapped[str | None] = mapped_column(String(8), index=True)
    sector: Mapped[str | None] = mapped_column(String(200))
    threat_actor: Mapped[str | None] = mapped_column(String(200))
    records_affected: Mapped[int | None] = mapped_column(BigInteger)
    data_classes: Mapped[list[str]] = mapped_column(ARRAY(String(200)), default=list, server_default="{}")
    tags: Mapped[list[str]] = mapped_column(ARRAY(String(200)), default=list, server_default="{}")
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default=text("'{}'::jsonb"))
    # Set when the same incident was already reported by another source (app/incidents/dedupe.py). Lists and
    # counts show only the main report; the others appear under it as "also reported by".
    duplicate_of_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), index=True, default=None
    )

    __table_args__ = (Index("uq_incidents_source_external", "source_id", "external_id", unique=True),)
