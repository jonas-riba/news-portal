"""Microsoft 365 tenant data: Service health issues, Message center posts, Defender device exposure."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, Index, Integer, String, Text, func, text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base

TENANT_ITEM_KINDS = ("issue", "message")


class TenantItem(Base):
    """A Service health issue (kind=issue) or a Message center post (kind=message) of the own tenant."""

    __tablename__ = "tenant_items"

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))
    external_id: Mapped[str] = mapped_column(String(64))  # "MC123456" / "EX654321"
    title: Mapped[str] = mapped_column(String(1000))
    services: Mapped[list[str]] = mapped_column(ARRAY(String(200)), default=list, server_default="{}")
    # issue: classification (incident / advisory); message: category (planForChange, preventOrFixIssue, …)
    category: Mapped[str | None] = mapped_column(String(64))
    severity: Mapped[str | None] = mapped_column(String(32))  # message: normal / high / critical
    status: Mapped[str | None] = mapped_column(String(64))  # issue: serviceDegradation, serviceRestored, …
    feature: Mapped[str | None] = mapped_column(String(300))
    is_major_change: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    is_resolved: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    action_required_by: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    start_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    end_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    summary: Mapped[str] = mapped_column(Text, default="", server_default="")
    body_text: Mapped[str] = mapped_column(Text, default="", server_default="")
    tags: Mapped[list[str]] = mapped_column(ARRAY(String(200)), default=list, server_default="{}")
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (Index("uq_tenant_items_kind_external", "kind", "external_id", unique=True),)


class DeviceExposure(Base):
    """Microsoft Defender Vulnerability Management: devices exposed to a CVE (replaced on every sync)."""

    __tablename__ = "device_exposure"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    devices: Mapped[int] = mapped_column(Integer)
    # [{"name": "windows_11", "vendor": "microsoft", "versions": ["10.0.26100.4652"], "devices": 12}]
    products: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)
    fixing_kbs: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list, server_default="{}")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
