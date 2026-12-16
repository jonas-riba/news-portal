"""/api/auth — login (password or Microsoft), logout, current user, password change."""

from __future__ import annotations

from urllib.parse import quote, urlsplit

from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

from app.api.deps import SESSION_COOKIE, CurrentSession, DbDep, SettingsDep, client_ip, set_session_cookie
from app.core.security import tokens_equal
from app.services import auth as auth_service
from app.services import entra

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    id: int
    username: str
    role: str
    display_name: str | None = None
    auth_provider: str = "local"


def _user_out(u) -> UserOut:  # noqa: ANN001
    return UserOut(
        id=u.id, username=u.username, role=u.role, display_name=u.display_name, auth_provider=u.auth_provider
    )


class SessionOut(BaseModel):
    user: UserOut
    csrf_token: str
    # "none": the portal has no sign-in (AUTH_MODE=none) — the UI hides sign-out and password change.
    auth_mode: str = "login"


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
    set_session_cookie(response, issued.token, settings)
    return SessionOut(user=_user_out(user), csrf_token=issued.csrf_token, auth_mode=settings.auth_mode)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(sess: CurrentSession, response: Response, db: DbDep, settings: SettingsDep) -> Response:
    auth_service.revoke_session(db, sess)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    response.delete_cookie(SESSION_COOKIE, path="/", secure=settings.cookie_secure, httponly=True, samesite="lax")
    return response


@router.get("/me", response_model=SessionOut)
def me(sess: CurrentSession, settings: SettingsDep) -> SessionOut:
    return SessionOut(user=_user_out(sess.user), csrf_token=sess.csrf_token, auth_mode=settings.auth_mode)


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(body: PasswordChangeIn, sess: CurrentSession, db: DbDep, settings: SettingsDep) -> Response:
    if settings.auth_mode == "none":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The portal runs without sign-in (AUTH_MODE=none).")
    if sess.user.auth_provider != "local":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This account signs in with Microsoft and has no password.")
    try:
        auth_service.change_password(db, sess.user, body.current_password, body.new_password, keep_session_id=sess.id)
    except auth_service.AuthError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect") from None
    except ValueError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e)) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- Sign in with Microsoft (Entra ID) ---------------------------------------------------------------


@router.get("/providers")
def providers(settings: SettingsDep) -> dict[str, bool]:
    """Which sign-in methods the login page offers (public)."""
    return {"local": settings.auth_mode == "login", "entra": settings.auth_mode == "login" and entra.enabled(settings)}


def _redirect_uri(request: Request, settings: SettingsDep) -> str:
    if settings.entra_redirect_uri:
        return settings.entra_redirect_uri
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or "localhost"
    return f"{request.url.scheme}://{host}/api/auth/entra/callback"


def _login_error(message: str) -> RedirectResponse:
    r = RedirectResponse(f"/login?error={quote(message[:300])}", status_code=status.HTTP_303_SEE_OTHER)
    r.delete_cookie(entra.FLOW_COOKIE, path="/api/auth/entra")
    return r


@router.get("/entra/start", include_in_schema=False)
def entra_start(request: Request, settings: SettingsDep, next: str = "/") -> Response:  # noqa: A002
    if not entra.enabled(settings):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Sign in with Microsoft is not enabled")
    flow = entra.start(settings, _redirect_uri(request, settings), next)
    r = RedirectResponse(flow.url, status_code=status.HTTP_303_SEE_OTHER)
    r.set_cookie(
        entra.FLOW_COOKIE,
        flow.cookie,
        max_age=entra.FLOW_MAX_AGE,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",  # sent on the top-level redirect back from Microsoft
        path="/api/auth/entra",
    )
    return r


@router.get("/entra/callback", include_in_schema=False)
def entra_callback(
    request: Request,
    db: DbDep,
    settings: SettingsDep,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
    error_description: str | None = None,
) -> Response:
    if not entra.enabled(settings):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Sign in with Microsoft is not enabled")
    flow = entra.unseal(settings, request.cookies.get(entra.FLOW_COOKIE))
    if error:
        first = (error_description or error).splitlines()[0][:200]
        return _login_error(f"Microsoft sign-in was cancelled or failed: {first}")
    if flow is None or not state or not code or not tokens_equal(state, flow.get("state")):
        return _login_error("The sign-in took too long or was started in another window. Please try again.")
    try:
        id_token = entra.redeem_code(settings, code, flow["verifier"], _redirect_uri(request, settings))
        claims = entra.validate_id_token(settings, id_token, flow["nonce"])
        user = entra.upsert_user(db, settings, claims)
    except entra.EntraError as e:
        db.rollback()
        return _login_error(str(e))
    ip = client_ip(request)
    old = auth_service.resolve_session(db, settings, request.cookies.get(SESSION_COOKIE))
    if old is not None:
        auth_service.revoke_session(db, old)
    issued = auth_service.create_session(db, settings, user, ip, request.headers.get("user-agent"))
    r = RedirectResponse(flow.get("next") or "/", status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(r, issued.token, settings)
    r.delete_cookie(entra.FLOW_COOKIE, path="/api/auth/entra")
    return r
