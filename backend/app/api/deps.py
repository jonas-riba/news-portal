"""Request dependencies: database session, current user, CSRF enforcement."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.core.security import tokens_equal
from app.db import new_session
from app.models import ROLE_ADMIN, User, UserSession
from app.services import auth as auth_service

SESSION_COOKIE = "mip_session"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# Changes a read-only ("viewer") account may still make: its own session/password, its own news
# read/bookmark state and its own saved views.
VIEWER_WRITABLE = ("/api/auth/", "/api/news/", "/api/saved-views")


def get_db() -> Iterator[Session]:
    db = new_session()
    try:
        yield db
    finally:
        db.close()


DbDep = Annotated[Session, Depends(get_db)]
SettingsDep = Annotated[Settings, Depends(get_settings)]


def client_ip(request: Request) -> str | None:
    # Uvicorn runs with --proxy-headers, so this is the client address reported by the Coolify proxy.
    return request.client.host if request.client else None


def set_session_cookie(response: Response, token: str, settings: Settings) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=int(settings.session_absolute_hours * 3600),
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )


def get_current_session(request: Request, response: Response, db: DbDep, settings: SettingsDep) -> UserSession:
    sess = auth_service.resolve_session(db, settings, request.cookies.get(SESSION_COOKIE))
    if sess is None and settings.auth_mode == "none" and request.method in SAFE_METHODS:
        # No sign-in: the first page load opens a session for the built-in administrator. Sessions
        # (and their CSRF tokens) are kept so that another website still cannot make changes through
        # the visitor's browser. A change request without a session is refused below as usual.
        user = auth_service.open_access_user(db, settings)
        issued = auth_service.create_session(db, settings, user, client_ip(request), request.headers.get("user-agent"))
        set_session_cookie(response, issued.token, settings)
        sess = issued.session
    if sess is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    if request.method not in SAFE_METHODS and not tokens_equal(request.headers.get(CSRF_HEADER), sess.csrf_token):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Missing or invalid CSRF token")
    if (
        request.method not in SAFE_METHODS
        and sess.user.role != ROLE_ADMIN
        and not request.url.path.startswith(VIEWER_WRITABLE)
    ):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Read-only account — ask an administrator to make this change.")
    return sess


CurrentSession = Annotated[UserSession, Depends(get_current_session)]


def get_current_user(sess: CurrentSession) -> User:
    return sess.user


CurrentUser = Annotated[User, Depends(get_current_user)]
