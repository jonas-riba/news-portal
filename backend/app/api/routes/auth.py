"""/api/auth — login, logout, current user, password change."""

from __future__ import annotations

from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from app.api.deps import SESSION_COOKIE, CurrentSession, DbDep, SettingsDep, client_ip
from app.services import auth as auth_service

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    id: int
    username: str
    role: str


class SessionOut(BaseModel):
    user: UserOut
    csrf_token: str


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


def _check_origin(request: Request) -> None:
    """Reject cross-site login posts (login CSRF). Browsers always send Origin on POST."""
    origin = request.headers.get("origin")
    if origin is None:
        return  # non-browser clients (curl, tests)
    host = request.headers.get("x-forwarded-host") or request.headers.get("host")
    if urlsplit(origin).netloc != host:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Cross-origin request rejected")


def _set_cookie(response: Response, token: str, settings: SettingsDep) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=int(settings.session_absolute_hours * 3600),
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )


@router.post("/login", response_model=SessionOut)
def login(body: LoginIn, request: Request, response: Response, db: DbDep, settings: SettingsDep) -> SessionOut:
    _check_origin(request)
    ip = client_ip(request)
    try:
        user = auth_service.authenticate(db, settings, body.username, body.password, ip)
    except auth_service.ThrottledError:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"Too many failed sign-in attempts. Try again in {settings.login_failure_window_minutes} minutes.",
        ) from None
    except auth_service.AuthError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid username or password") from None
    # Session fixation protection: any session the browser presented is discarded.
    old = auth_service.resolve_session(db, settings, request.cookies.get(SESSION_COOKIE))
    if old is not None:
        auth_service.revoke_session(db, old)
    issued = auth_service.create_session(db, settings, user, ip, request.headers.get("user-agent"))
    _set_cookie(response, issued.token, settings)
    return SessionOut(user=UserOut(id=user.id, username=user.username, role=user.role), csrf_token=issued.csrf_token)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(sess: CurrentSession, response: Response, db: DbDep, settings: SettingsDep) -> Response:
    auth_service.revoke_session(db, sess)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    response.delete_cookie(SESSION_COOKIE, path="/", secure=settings.cookie_secure, httponly=True, samesite="lax")
    return response


@router.get("/me", response_model=SessionOut)
def me(sess: CurrentSession) -> SessionOut:
    u = sess.user
    return SessionOut(user=UserOut(id=u.id, username=u.username, role=u.role), csrf_token=sess.csrf_token)


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(body: PasswordChangeIn, sess: CurrentSession, db: DbDep) -> Response:
    try:
        auth_service.change_password(db, sess.user, body.current_password, body.new_password, keep_session_id=sess.id)
    except auth_service.AuthError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect") from None
    except ValueError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e)) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)
