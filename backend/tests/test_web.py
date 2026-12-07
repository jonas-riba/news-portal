from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_app

from .conftest import login


def test_health_endpoints_are_public(client):
    assert client.get("/api/health/live").json() == {"status": "ok"}
    assert client.get("/api/health/ready").json() == {"status": "ok"}


def test_security_headers(client):
    h = client.get("/api/health/live").headers
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert "default-src 'self'" in h["content-security-policy"]
    assert h["cache-control"] == "no-store"


def test_api_docs_disabled_in_production(settings, monkeypatch):
    monkeypatch.setattr(settings, "app_env", "production")
    c = TestClient(create_app(settings))
    assert c.get("/api/docs").status_code == 404
    assert c.get("/api/openapi.json").status_code == 404


def test_system_status(client):
    login(client)
    body = client.get("/api/system/status").json()
    assert body["database"]["ok"] is True and body["database"]["schema_revision"]
    assert body["timezone"] == "Europe/Zurich"
    assert body["worker"]["online"] is False  # no worker in this test


def test_spa_is_served_with_fallback(settings, monkeypatch, tmp_path: Path):
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<html>spa</html>")
    (tmp_path / "assets" / "app.js").write_text("console.log(1)")
    (tmp_path / "favicon.svg").write_text("<svg/>")
    monkeypatch.setattr(settings, "static_dir", tmp_path)
    c = TestClient(create_app(settings))
    assert c.get("/").text == "<html>spa</html>"
    assert c.get("/security/vulnerabilities").text == "<html>spa</html>"  # client-side route
    assert c.get("/assets/app.js").text == "console.log(1)"
    assert c.get("/favicon.svg").text == "<svg/>"
    assert c.get("/api/does-not-exist").status_code == 404  # API is never shadowed by the SPA
    assert c.get("/api/health/live").json() == {"status": "ok"}


def test_spa_does_not_serve_files_outside_static_dir(settings, monkeypatch, tmp_path: Path):
    static = tmp_path / "static"
    static.mkdir()
    (static / "index.html").write_text("index")
    (tmp_path / "secret.txt").write_text("secret")
    monkeypatch.setattr(settings, "static_dir", static)
    c = TestClient(create_app(settings))
    for path in ("/../secret.txt", "/%2e%2e/secret.txt", "/..%2fsecret.txt"):
        assert "secret" not in c.get(path).text
