from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app.models import LoginAttempt, User, UserSession
from app.models.base import utcnow
from app.services import auth as auth_service

from .conftest import ADMIN_PASSWORD, login


def test_login_sets_hardened_cookie(client):
    r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
    assert r.status_code == 200
    body = r.json()
    assert body["user"]["username"] == "admin" and body["user"]["role"] == "admin"
    assert len(body["csrf_token"]) >= 40
    cookie = r.headers["set-cookie"].lower()
    assert "mip_session=" in cookie and "httponly" in cookie and "samesite=lax" in cookie and "path=/" in cookie


def test_secure_cookie_flag_in_production_settings(client, settings, monkeypatch):
    monkeypatch.setattr(settings, "cookie_secure", True)
    r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
    assert "secure" in r.headers["set-cookie"].lower()


def test_session_token_is_not_stored_in_plaintext(client, db):
    client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
    token = client.cookies.get("mip_session")
    stored = db.scalar(select(UserSession.token_hash))
    assert token and stored and token != stored and len(stored) == 64


def test_username_is_case_insensitive(client):
    assert client.post("/api/auth/login", json={"username": " ADMIN ", "password": ADMIN_PASSWORD}).status_code == 200


@pytest.mark.parametrize("username,password", [("admin", "wrong password!"), ("nobody", ADMIN_PASSWORD)])
def test_bad_credentials_give_the_same_answer(client, username, password):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 401
    assert r.json()["detail"] == "Invalid username or password"


def test_protected_endpoints_require_login(client):
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/system/status").status_code == 401
    assert client.post("/api/auth/logout").status_code == 401


def test_me_returns_user_and_csrf(client):
    csrf = login(client)
    r = client.get("/api/auth/me")
    assert r.status_code == 200 and r.json()["csrf_token"] == csrf


def test_state_changing_requests_require_csrf(client):
    csrf = login(client)
    assert client.post("/api/auth/logout").status_code == 403
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": "forged"}).status_code == 403
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 204


def test_logout_revokes_the_session(client, db):
    csrf = login(client)
    token = client.cookies.get("mip_session")
    client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    assert db.scalar(select(func.count()).select_from(UserSession)) == 0
    client.cookies.set("mip_session", token)  # replaying the old cookie must not work
    assert client.get("/api/auth/me").status_code == 401


def test_login_throttling(client, settings):
    for _ in range(settings.login_max_failures):
        assert (
            client.post("/api/auth/login", json={"username": "admin", "password": "nope-nope-nope"}).status_code == 401
        )
    r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
    assert r.status_code == 429  # even the right password is refused while throttled


def test_throttling_window_expires(client, db, settings):
    old = utcnow() - timedelta(minutes=settings.login_failure_window_minutes + 1)
    db.add_all([LoginAttempt(username="admin", ip="1.2.3.4", succeeded=False, attempted_at=old) for _ in range(10)])
    db.commit()
    assert client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}).status_code == 200


def test_cross_origin_login_is_rejected(client):
    r = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": ADMIN_PASSWORD},
        headers={"Origin": "https://evil.example"},
    )
    assert r.status_code == 403
    ok = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": ADMIN_PASSWORD},
        headers={"Origin": "http://testserver"},
    )
    assert ok.status_code == 200


def test_login_replaces_existing_session(client, db):
    login(client)
    login(client)
    assert db.scalar(select(func.count()).select_from(UserSession)) == 1


def test_expired_sessions_are_rejected(client, db):
    login(client)
    sess = db.scalar(select(UserSession))
    sess.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert client.get("/api/auth/me").status_code == 401
    db.expire_all()
    assert db.scalar(select(func.count()).select_from(UserSession)) == 0


def test_absolute_session_lifetime(client, db):
    login(client)
    sess = db.scalar(select(UserSession))
    sess.absolute_expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert client.get("/api/auth/me").status_code == 401


def test_inactive_user_cannot_sign_in(client, db):
    db.execute(User.__table__.update().values(is_active=False))
    db.commit()
    assert client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}).status_code == 401


def test_password_change(client, db):
    from fastapi.testclient import TestClient

    from app.main import create_app

    csrf = login(client)
    other = TestClient(create_app())
    login(other)  # a second device
    bad = client.post(
        "/api/auth/password",
        json={"current_password": "wrong", "new_password": "a new long password"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad.status_code == 400
    weak = client.post(
        "/api/auth/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": "short"},
        headers={"X-CSRF-Token": csrf},
    )
    assert weak.status_code == 400 and "12" in weak.json()["detail"]
    ok = client.post(
        "/api/auth/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": "a new long password"},
        headers={"X-CSRF-Token": csrf},
    )
    assert ok.status_code == 204
    assert client.get("/api/auth/me").status_code == 200  # this session stays
    assert other.get("/api/auth/me").status_code == 401  # other sessions are signed out
    client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    assert client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}).status_code == 401
    login(client, password="a new long password")


def test_ensure_admin_never_overwrites(db, settings):
    user = db.scalar(select(User))
    original = user.password_hash
    assert auth_service.ensure_admin(db, settings) == "exists"
    db.refresh(user)
    assert user.password_hash == original
    assert db.scalar(select(func.count()).select_from(User)) == 1


def test_ensure_admin_rejects_weak_initial_password(db, settings, monkeypatch):
    from pydantic import SecretStr

    db.execute(User.__table__.delete())
    db.commit()
    monkeypatch.setattr(settings, "admin_initial_password", SecretStr("short"))
    with pytest.raises(ValueError):
        auth_service.ensure_admin(db, settings)
    monkeypatch.setattr(settings, "admin_initial_password", None)
    assert auth_service.ensure_admin(db, settings) == "missing-password"


def test_cli_reset_password(client, db, monkeypatch):
    import io

    from app import cli

    login(client)
    monkeypatch.setattr("sys.stdin", io.StringIO("reset via the cli 42\n"))
    assert cli.main(["reset-password", "admin"]) == 0
    assert client.get("/api/auth/me").status_code == 401  # all sessions revoked
    login(client, password="reset via the cli 42")


# --- AUTH_MODE=none (access secured by a proxy such as NetBird) -------------------------------------


@pytest.fixture
def open_access(settings, monkeypatch):
    monkeypatch.setattr(settings, "auth_mode", "none")
    return settings


def test_open_access_opens_an_admin_session_on_first_load(client, open_access):
    r = client.get("/api/auth/me")
    assert r.status_code == 200
    body = r.json()
    assert body["user"]["username"] == "admin" and body["user"]["role"] == "admin"
    assert body["auth_mode"] == "none" and len(body["csrf_token"]) >= 40
    assert "mip_session=" in r.headers["set-cookie"].lower()
    # The cookie is reused: no new session per request.
    assert client.get("/api/system/status").status_code == 200
    assert "set-cookie" not in client.get("/api/auth/me").headers


def test_open_access_still_requires_csrf_for_changes(client, open_access):
    # Without a session a change request is refused (no session is opened for it) …
    assert client.post("/api/auth/logout").status_code == 401
    # … and with one, the CSRF token is still required.
    csrf = client.get("/api/auth/me").json()["csrf_token"]
    assert client.post("/api/auth/logout").status_code == 403
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": "forged"}).status_code == 403
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 204


def test_open_access_has_no_password_or_login_providers(client, open_access):
    csrf = client.get("/api/auth/me").json()["csrf_token"]
    r = client.post(
        "/api/auth/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": "another long password"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 400
    assert client.get("/api/auth/providers").json() == {"local": False, "entra": False}


def test_open_access_creates_a_passwordless_admin_on_an_empty_database(db, open_access, monkeypatch):
    db.execute(UserSession.__table__.delete())
    db.execute(User.__table__.delete())
    db.commit()
    monkeypatch.setattr(open_access, "admin_initial_password", None)
    assert auth_service.ensure_admin(db, open_access) == "created"
    admin = db.scalar(select(User))
    assert admin.role == "admin" and admin.password_hash == auth_service.NO_PASSWORD
    with pytest.raises(auth_service.AuthError):
        auth_service.authenticate(db, open_access, "admin", "!none", None)


def test_login_mode_is_unchanged(client):
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/auth/providers").json()["local"] is True
