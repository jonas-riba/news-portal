"""All ORM models. Import from here so Alembic sees the complete metadata."""

from app.models.base import Base
from app.models.collection import CollectionRun, CollectionRunStep
from app.models.incidents import Incident
from app.models.insights import MetricSnapshot, SavedView
from app.models.news import Article, ArticleState, Source
from app.models.service_status import ServiceComponent, ServiceProvider, ServiceStatusPeriod
from app.models.system import AppSetting, WorkerHeartbeat
from app.models.tenant import DeviceExposure, TenantItem
from app.models.vuln import (
    CollectorState,
    PatchRollout,
    Product,
    Vulnerability,
    VulnerabilityAffected,
    VulnerabilityAssignment,
    VulnerabilityHistory,
    VulnerabilityMatch,
    VulnerabilityTriage,
)

__all__ = [
    "AppSetting",
    "Article",
    "ArticleState",
    "Base",
    "CollectionRun",
    "CollectionRunStep",
    "CollectorState",
    "DeviceExposure",
    "Incident",
    "MetricSnapshot",
    "Product",
    "SavedView",
    "ServiceComponent",
    "ServiceProvider",
    "ServiceStatusPeriod",
    "Source",
    "TenantItem",
    "Vulnerability",
    "VulnerabilityAffected",
    "VulnerabilityHistory",
    "VulnerabilityMatch",
    "PatchRollout",
    "VulnerabilityAssignment",
    "VulnerabilityTriage",
    "WorkerHeartbeat",
]
