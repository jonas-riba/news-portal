"""Vulnerabilities (merged per CVE from MSRC, NVD, CISA KEV), product inventory and matches."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base

CONFIDENCE_LEVELS = ("confirmed", "potential", "unconfirmed")
SEVERITIES = ("critical", "high", "medium", "low", "none", "unknown")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), unique=True)
    # Raw per-source views: {"msrc": {...}, "nvd": {...}, "kev": {...}}. Derived columns below are
    # recomputed from these after every update (see app/vulns/derive.py).
    source_data: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, server_default=text("'{}'::jsonb"))
    sources: Mapped[list[str]] = mapped_column(ARRAY(String(16)), default=list, server_default="{}")

    title: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    last_modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str | None] = mapped_column(String(300))
    cvss_version: Mapped[str | None] = mapped_column(String(8))
    severity: Mapped[str] = mapped_column(String(16), default="unknown", index=True)
    msrc_severity: Mapped[str | None] = mapped_column(String(32))
    impact: Mapped[str | None] = mapped_column(String(200))
    cwes: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list, server_default="{}")
    exploited: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"), index=True)
    publicly_disclosed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"), index=True)
    kev_date_added: Mapped[date | None] = mapped_column(Date)
    kev_due_date: Mapped[date | None] = mapped_column(Date)
    kev_ransomware: Mapped[str | None] = mapped_column(String(32))
    kev_required_action: Mapped[str | None] = mapped_column(Text)
    # Microsoft security update release the CVE was published in, e.g. "2026-Nov" (Patch Tuesday).
    msrc_release: Mapped[str | None] = mapped_column(String(16), index=True)
    # FIRST.org EPSS: probability (0–1) of exploitation activity in the next 30 days, and its percentile.
    epss_score: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    epss_date: Mapped[date | None] = mapped_column(Date)
    has_patch: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    patches: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    mitigations: Mapped[str] = mapped_column(Text, default="")
    references: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, server_default=text("'[]'::jsonb"))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    affected: Mapped[list[VulnerabilityAffected]] = relationship(
        back_populates="vulnerability", cascade="all, delete-orphan"
    )


class VulnerabilityAffected(Base):
    """One affected-product statement from one source (an NVD CPE match or an MSRC product)."""

    __tablename__ = "vulnerability_affected"

    id: Mapped[int] = mapped_column(primary_key=True)
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(16))
    cpe_criteria: Mapped[str | None] = mapped_column(String(400))
    product_name: Mapped[str | None] = mapped_column(String(400))
    version_start_including: Mapped[str | None] = mapped_column(String(64))
    version_start_excluding: Mapped[str | None] = mapped_column(String(64))
    version_end_including: Mapped[str | None] = mapped_column(String(64))
    version_end_excluding: Mapped[str | None] = mapped_column(String(64))
    fixed_build: Mapped[str | None] = mapped_column(String(128))
    kb_articles: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list, server_default="{}")

    vulnerability: Mapped[Vulnerability] = relationship(back_populates="affected")


class VulnerabilityHistory(Base):
    __tablename__ = "vulnerability_history"

    id: Mapped[int] = mapped_column(primary_key=True)
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True)
    changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    source: Mapped[str] = mapped_column(String(16))
    # {"field": {"old": ..., "new": ...}}; an entry with {"created": true} marks the first appearance.
    changes: Mapped[dict[str, Any]] = mapped_column(JSONB)


class Product(Base):
    __tablename__ = "products"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    vendor: Mapped[str] = mapped_column(String(200))
    aliases: Mapped[list[str]] = mapped_column(ARRAY(String(200)), default=list, server_default="{}")
    # CPE 2.3 prefixes "cpe:2.3:<part>:<vendor>:<product>"; a trailing * in the product is a wildcard.
    cpe_patterns: Mapped[list[str]] = mapped_column(ARRAY(String(300)), default=list, server_default="{}")
    # Glob patterns (case-insensitive) for MSRC product names, e.g. "Windows 11 Version 24H2*".
    msrc_product_patterns: Mapped[list[str]] = mapped_column(ARRAY(String(300)), default=list, server_default="{}")
    # Versions/builds in use, e.g. "10.0.26100.4652" or "131.0.6778.86". Empty = unknown.
    deployed_versions: Mapped[list[str]] = mapped_column(ARRAY(String(64)), default=list, server_default="{}")
    is_cloud_service: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    # "Kept current": updates are installed within this many days (auto-update, monthly patching). Without
    # deployed versions, CVEs whose fix is older than that no longer match. None = off.
    update_window_days: Mapped[int | None] = mapped_column(Integer)
    # "manual" or "intune": deployed_versions are replaced by the versions Intune reports on every run.
    version_source: Mapped[str] = mapped_column(String(16), default="manual", server_default="manual")
    # Intune mapping: "os:Windows" (device OS builds) or glob patterns on detected app names ("Google Chrome").
    intune_patterns: Mapped[list[str]] = mapped_column(ARRAY(String(200)), default=list, server_default="{}")
    # {"10.0.26100.4652": 34, …} — devices per synced version.
    version_devices: Mapped[dict[str, int]] = mapped_column(JSONB, default=dict, server_default=text("'{}'::jsonb"))
    versions_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))
    notes: Mapped[str] = mapped_column(Text, default="", server_default="")
    seeded: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class VulnerabilityMatch(Base):
    __tablename__ = "vulnerability_matches"

    id: Mapped[int] = mapped_column(primary_key=True)
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerabilities.id", ondelete="CASCADE"))
    product_id: Mapped[int] = mapped_column(ForeignKey("products.id", ondelete="CASCADE"), index=True)
    confidence: Mapped[str] = mapped_column(String(16), index=True)
    reasons: Mapped[list[str]] = mapped_column(JSONB, default=list)
    matched_versions: Mapped[list[str]] = mapped_column(ARRAY(String(64)), default=list, server_default="{}")
    first_matched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    product: Mapped[Product] = relationship()

    __table_args__ = (Index("uq_vulnerability_matches_pair", "vulnerability_id", "product_id", unique=True),)


class CollectorState(Base):
    """Incremental cursors per collector (NVD lastModified windows, MSRC document revisions, …)."""

    __tablename__ = "collector_state"

    key: Mapped[str] = mapped_column(String(200), primary_key=True)
    value: Mapped[Any] = mapped_column(JSONB)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


TRIAGE_STATUSES = ("in_progress", "patched", "not_affected", "risk_accepted")  # no row = "open"


class VulnerabilityTriage(Base):
    """The administrator's decision per CVE. Kept separately from matches (which are recomputed)."""

    __tablename__ = "vulnerability_triage"

    vulnerability_id: Mapped[int] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), primary_key=True
    )
    status: Mapped[str] = mapped_column(String(16), index=True)
    note: Mapped[str] = mapped_column(Text, default="", server_default="")
    # State when the decision was made: {"is_kev", "exploited", "severity", "product_ids"} — used to
    # reopen a decision automatically when the situation gets worse.
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class VulnerabilityAssignment(Base):
    """Who handles a CVE and the ticket for it — independent of the triage decision (which may be "open")."""

    __tablename__ = "vulnerability_assignments"

    vulnerability_id: Mapped[int] = mapped_column(
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"), primary_key=True
    )
    # A name, not a user account: most installations have one local account, the work is done by several people.
    owner: Mapped[str] = mapped_column(String(100), default="", server_default="")
    ticket: Mapped[str] = mapped_column(String(300), default="", server_default="")
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (Index("ix_vulnerability_assignments_owner_lower", func.lower(owner)),)


class PatchRollout(Base):
    """Patch Tuesday checklist: the update of one release was rolled out to one product."""

    __tablename__ = "patch_rollouts"

    id: Mapped[int] = mapped_column(primary_key=True)
    release: Mapped[str] = mapped_column(String(16), index=True)
    product_id: Mapped[int] = mapped_column(ForeignKey("products.id", ondelete="CASCADE"))
    done_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    done_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    note: Mapped[str] = mapped_column(String(300), default="", server_default="")

    __table_args__ = (UniqueConstraint("release", "product_id", name="uq_patch_rollouts_release_product"),)
