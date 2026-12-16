"""Application settings, loaded from environment variables (validated at start-up)."""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL

_TIME = re.compile(r"^(\d{1,2}):(\d{2})$")


def parse_times(value: str) -> list[tuple[int, int]]:
    """Parse '06:00, 12:00,17:00' into [(6, 0), (12, 0), (17, 0)], sorted and without duplicates."""
    slots: set[tuple[int, int]] = set()
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        m = _TIME.match(part)
        if not m or int(m[1]) > 23 or int(m[2]) > 59:
            raise ValueError(f"COLLECTION_TIMES: {part!r} is not a time like 06:00")
        slots.add((int(m[1]), int(m[2])))
    if not slots:
        raise ValueError("COLLECTION_TIMES needs at least one time, e.g. 06:00")
    return sorted(slots)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore", case_sensitive=False)

    app_env: Literal["production", "development", "test"] = "production"
    # Used as HMAC key for session tokens. Must be long and random.
    app_secret_key: SecretStr = Field(min_length=32)
    log_level: str = "INFO"

    # Database — passed as parts so passwords never need URL encoding.
    postgres_host: str = "db"
    postgres_port: int = 5432
    postgres_db: str = "intel"
    postgres_user: str = "intel"
    postgres_password: SecretStr
    # Optional full URL override (used by tests / tooling).
    database_url: str | None = None
    db_pool_size: int = 5

    # Authentication
    # "login": sign-in with username/password (or Microsoft). "none": no sign-in page at all — every
    # visitor works as the built-in administrator. Only for deployments where an authenticating proxy
    # (for example NetBird) is the only way to reach the web port.
    auth_mode: Literal["login", "none"] = "login"
    admin_username: str = "admin"
    admin_initial_password: SecretStr | None = None
    cookie_secure: bool = True
    session_idle_hours: float = 12
    session_absolute_hours: float = 24 * 7
    login_max_failures: int = 5
    login_failure_window_minutes: int = 15

    # Web
    static_dir: Path = Path("/app/frontend_dist")

    # Worker
    scheduler_timezone: str = "Europe/Zurich"
    # Scheduled collection runs per day, local times in scheduler_timezone ("HH:MM", comma-separated).
    collection_times: str = "06:00,12:00,17:00"
    queue_poll_seconds: int = Field(default=20, ge=5, le=300)
    worker_heartbeat_seconds: int = 30

    # Vulnerability intelligence
    nvd_api_key: SecretStr | None = None
    msrc_months: int = Field(default=3, ge=1, le=24)
    nvd_initial_days: int = Field(default=120, ge=1, le=120)
    nvd_max_age_days: int = Field(default=365, ge=30, le=3650)
    msrc_skip_product_prefixes: list[str] = ["azl", "Azure Linux", "CBL Mariner", "CBL-Mariner"]
    # Backups (scripts/backup.sh records each dump; older than this → warning on the dashboard and in the digest)
    backup_max_age_hours: int = Field(default=26, ge=1, le=24 * 60)
    worker_heartbeat_file: Path = Path("/tmp/worker-heartbeat")  # noqa: S108 — container-local liveness file

    # Notifications (secrets only here; recipients and switches are edited in the UI)
    teams_webhook_url: SecretStr | None = (
        None  # Teams "Workflows" webhook (Post to a channel when a webhook request is received)
    )
    smtp_host: str | None = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_security: Literal["starttls", "ssl", "none"] = "starttls"
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_from: str | None = None

    # Microsoft 365 tenant (one Entra ID app registration; see docs/microsoft-tenant.md). Used for
    # Service health / Message center / Intune (Microsoft Graph), Defender vulnerability data and,
    # with ENTRA_LOGIN=true, for "Sign in with Microsoft".
    ms_tenant_id: str | None = None
    ms_client_id: str | None = None
    ms_client_secret: SecretStr | None = None
    entra_login: bool = False
    # App roles (Entra ID → App registration → App roles) that grant portal access.
    entra_admin_role: str = "Portal.Admin"
    entra_reader_role: str = "Portal.Reader"
    # Optional: the redirect URI registered in Entra ID (default: https://<host>/api/auth/entra/callback).
    entra_redirect_uri: str | None = None

    # Optional AI summaries of public news articles with Claude (switched on in Settings).
    anthropic_api_key: SecretStr | None = None
    ai_summary_model: str = Field(default="claude-opus-5-5", min_length=1, max_length=64)
    ai_summaries_per_run: int = Field(default=20, ge=1, le=200)

    @field_validator(
        "nvd_api_key",
        "ms_tenant_id",
        "ms_client_id",
        "ms_client_secret",
        "entra_redirect_uri",
        "anthropic_api_key",
        "admin_initial_password",
        "teams_webhook_url",
        "smtp_host",
        "smtp_username",
        "smtp_password",
        "smtp_from",
        mode="before",
    )
    @classmethod
    def _empty_is_none(cls, v: object) -> object:
        # Compose passes unset optional variables as "" — that means "not configured".
        return None if isinstance(v, str) and not v.strip() else v

    @field_validator("ms_tenant_id")
    @classmethod
    def _tenant(cls, v: object) -> object:
        # A GUID or a verified domain — it becomes part of login.microsoftonline.com URLs.
        if isinstance(v, str) and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", v.strip()):
            raise ValueError("MS_TENANT_ID must be a tenant GUID or domain name")
        return v.strip() if isinstance(v, str) else v

    @property
    def microsoft_configured(self) -> bool:
        return bool(self.ms_tenant_id and self.ms_client_id and self.ms_client_secret)

    @field_validator("log_level")
    @classmethod
    def _upper(cls, v: str) -> str:
        return v.upper()

    @field_validator("collection_times")
    @classmethod
    def _times(cls, v: str) -> str:
        slots = parse_times(v)  # raises ValueError with a clear message
        return ",".join(f"{h:02d}:{m:02d}" for h, m in slots)

    @property
    def collection_slots(self) -> list[tuple[int, int]]:
        """Scheduled run times as sorted (hour, minute) pairs."""
        return parse_times(self.collection_times)

    @property
    def schedule_label(self) -> str:
        return f"daily {', '.join(f'{h:02d}:{m:02d}' for h, m in self.collection_slots)} {self.scheduler_timezone}"

    @property
    def sqlalchemy_url(self) -> URL | str:
        if self.database_url:
            return self.database_url.replace("postgresql://", "postgresql+psycopg://", 1)
        return URL.create(
            "postgresql+psycopg",
            username=self.postgres_user,
            password=self.postgres_password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
