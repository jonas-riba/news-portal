"""All ORM models. Import from here so Alembic sees the complete metadata."""

from app.models.base import Base
from app.models.collection import CollectionRun, CollectionRunStep
from app.models.identity import ROLE_ADMIN, ROLE_VIEWER, LoginAttempt, User, UserSession
from app.models.incidents import Incident
from app.models.insights import MetricSnapshot, SavedView
from app.models.news import Article, ArticleUserState, Source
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
    "ROLE_ADMIN",
    "ROLE_VIEWER",
    "AppSetting",
    "Article",
    "ArticleUserState",
    "Base",
    "CollectionRun",
    "CollectionRunStep",
    "CollectorState",
    "DeviceExposure",
    "Incident",
    "LoginAttempt",
    "MetricSnapshot",
    "Product",
    "SavedView",
    "Source",
    "TenantItem",
    "User",
    "UserSession",
    "Vulnerability",
    "VulnerabilityAffected",
    "VulnerabilityHistory",
    "VulnerabilityMatch",
    "PatchRollout",
    "VulnerabilityAssignment",
    "VulnerabilityTriage",
    "WorkerHeartbeat",
]
