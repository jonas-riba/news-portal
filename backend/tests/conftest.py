"""Test fixtures: a real, throw-away PostgreSQL server (pgserver) and a migrated schema.

Set TEST_DATABASE_URL to run against an existing PostgreSQL instead (e.g. in a container).
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine, text


def _start_database() -> tuple[str, object | None]:
    url = os.environ.get("TEST_DATABASE_URL")
    if url:
        return url, None
    import pgserver

    server = pgserver.get_server(tempfile.mkdtemp(prefix="mip-test-pg-"), cleanup_mode="delete")
    admin_url = server.get_uri()
    eng = create_engine(admin_url.replace("postgresql://", "postgresql+psycopg://"), isolation_level="AUTOCOMMIT")
    with eng.connect() as c:
        c.execute(text("DROP DATABASE IF EXISTS mip_test"))
        c.execute(text("CREATE DATABASE mip_test"))
    eng.dispose()
    return admin_url.rsplit("/", 1)[0] + "/mip_test", server


_DB_URL, _SERVER = _start_database()

# Settings are read from the environment — configure before the app is imported anywhere.
os.environ.update(
    {
        "APP_ENV": "test",
        "APP_SECRET_KEY": "test-secret-key-test-secret-key-0123456789",
        "DATABASE_URL": _DB_URL,
        "POSTGRES_PASSWORD": "unused-in-tests",
        "ADMIN_USERNAME": "admin",
        "ADMIN_INITIAL_PASSWORD": "correct horse battery",
        "COOKIE_SECURE": "false",
        "LOG_LEVEL": "WARNING",
        "STATIC_DIR": tempfile.mkdtemp(prefix="mip-static-"),
        "WORKER_HEARTBEAT_FILE": os.path.join(tempfile.mkdtemp(prefix="mip-hb-"), "hb"),
    }
)

from app.cli import ensure_admin, migrate  # noqa: E402
from app.config import get_settings  # noqa: E402
from app.db import get_engine, new_session  # noqa: E402

ADMIN_PASSWORD = "correct horse battery"


@pytest.fixture(scope="session", autouse=True)
def _schema() -> Iterator[None]:
    migrate()
    yield
    get_engine().dispose()


TABLES = [
    "users",
    "saved_views",
    "metric_snapshots",
    "user_sessions",
    "login_attempts",
    "app_settings",
    "worker_heartbeats",
    "sources",
    "articles",
    "article_user_state",
    "collection_runs",
    "collection_run_steps",
    "vulnerabilities",
    "vulnerability_affected",
    "vulnerability_history",
    "vulnerability_matches",
    "products",
    "collector_state",
    "incidents",
    "vulnerability_triage",
    "tenant_items",
    "device_exposure",
]


@pytest.fixture(autouse=True)
def _clean_tables() -> Iterator[None]:
    """Every test starts with empty tables plus the bootstrapped admin."""
    with get_engine().begin() as conn:
        conn.execute(text(f"TRUNCATE {', '.join(TABLES)} RESTART IDENTITY CASCADE"))
    ensure_admin()
    yield


@pytest.fixture
def db():
    s = new_session()
    try:
        yield s
    finally:
        s.close()


@pytest.fixture
def settings():
    return get_settings()


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from app.main import create_app

    with TestClient(create_app(), base_url="http://testserver") as c:
        yield c


def login(client, username: str = "admin", password: str = ADMIN_PASSWORD) -> str:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return r.json()["csrf_token"]
