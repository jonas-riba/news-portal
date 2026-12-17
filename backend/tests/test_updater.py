"""Applying updates from the web interface: the portal only reads status files and leaves request files."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.main import create_app
from app.services.updater import US, parse_commit, parse_info

from .conftest import NO_PORTAL_HEADER

SHA1 = "1bf809d3f9556e9fae9559ff2837cc7acc19b0e6"
SHA2 = "89b5117ce84bf11ee93bc90fe216183fbe1ecc80"


def _client(updater_dir: Path | None) -> TestClient:
    app = create_app()
    settings = get_settings().model_copy(update={"updater_dir": updater_dir})
    app.dependency_overrides[get_settings] = lambda: settings
    return TestClient(app, base_url="http://testserver", headers={"X-Portal-Request": "1"})


@pytest.fixture
def updater(tmp_path: Path) -> Path:
    (tmp_path / "requests").mkdir()
    status = tmp_path / "status"
    status.mkdir()
    (status / "state").write_text("idle\n")
    (status / "info").write_text(
        f"branch=main\ncheck_error=\nchecked_at=2099-01-01T10:00:00Z\nfrom={SHA1}\nto={SHA2}\n"
        "result=succeeded\nmessage=Deployed 89b5117\n"
        "started_at=2099-01-01T09:58:00Z\nfinished_at=2099-01-01T09:59:30Z\n"
    )
    (status / "current").write_text(f"{SHA2}{US}Second commit{US}2099-01-01T09:00:00+01:00\n", encoding="utf-8")
    (status / "pending").write_text(
        f"{SHA1}{US}Add “service status” | page{US}2099-01-01T11:00:00+01:00\n", encoding="utf-8"
    )
    (status / "update.log").write_text("== update\nstub deploy --no-pull\n== done\n")
    return tmp_path


def test_parsers_ignore_garbage():
    assert parse_commit(f"{SHA1}{US}Fix{US}2026-12-17T10:00:00Z")["subject"] == "Fix"
    assert parse_commit("not-a-sha\x1fx\x1fy") is None
    assert parse_info("result=ok\nBAD KEY=x\nno separator\nmessage=a=b") == {"result": "ok", "message": "a=b"}


def test_not_configured_on_coolify():
    with _client(None) as c:
        assert c.get("/api/system/updater").json() == {"configured": False}
        r = c.post("/api/system/updater/update")
        assert r.status_code == 409 and "not set up" in r.json()["detail"]


def test_mounted_but_host_side_not_installed(tmp_path):
    (tmp_path / "requests").mkdir()
    (tmp_path / "status").mkdir()
    with _client(tmp_path) as c:
        assert c.get("/api/system/updater").json()["installed"] is False
        r = c.post("/api/system/updater/update")
        assert r.status_code == 409 and "install-updater.sh" in r.json()["detail"]
    assert not list((tmp_path / "requests").iterdir())


def test_status_and_update_request(updater):
    with _client(updater) as c:
        st = c.get("/api/system/updater").json()
        assert st["installed"] and st["state"] == "idle" and not st["check_stale"]
        assert st["current"]["sha"] == SHA2 and st["pending_count"] == 1
        assert st["pending"][0]["subject"] == "Add “service status” | page"
        assert st["last_update"]["result"] == "succeeded" and st["last_update"]["to"] == SHA2
        assert "stub deploy" in st["log"]
        # another website cannot trigger it through a visitor's browser
        assert c.post("/api/system/updater/update", headers=NO_PORTAL_HEADER).status_code == 403
        assert not (updater / "requests" / "update.request").exists()
        r = c.post("/api/system/updater/update")
        assert r.status_code == 202 and r.json()["requested"] == ["update"]
        assert (updater / "requests" / "update.request").is_file()
        # a second click while the first request waits is refused
        assert c.post("/api/system/updater/update").status_code == 409
        assert c.post("/api/system/updater/check").status_code == 409
        assert c.post("/api/system/updater/reboot").status_code == 422


def test_no_request_while_updating(updater):
    (updater / "status" / "state").write_text("updating\n")
    with _client(updater) as c:
        assert c.post("/api/system/updater/check").status_code == 409
    (updater / "status" / "state").write_text("idle\n")
    with _client(updater) as c:
        assert c.post("/api/system/updater/check").status_code == 202
    assert (updater / "requests" / "check.request").is_file()
