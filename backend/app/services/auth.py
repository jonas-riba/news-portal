"""Authentication domain logic: login, sessions, throttling, password changes, admin bootstrap."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.security import (
    hash_password,
    needs_rehash,
    new_token,
    password_problem,
    token_digest,
    verify_password,
)
from app.models import ROLE_ADMIN, LoginAttempt, User, UserSession
from app.models.base import utcnow

log = logging.getLogger(__name__)

# Stored instead of a hash for accounts that have no password (AUTH_MODE=none). It is not an argon2
# hash, so verify_password never accepts anything for it.
NO_PASSWORD = "!none"  # noqa: S105 — a marker, not a secret


class AuthError(Exception):
    """Login failed (deliberately unspecific)."""


class ThrottledError(Exception):
    """Too many failed attempts."""


@dataclass
class IssuedSession:
    token: str
    csrf_token: str
    session: UserSession


def _find_user(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(func.lower(User.username) == username.strip().lower()))


def is_throttled(db: Session, settings: Settings, username: str, ip: str | None) -> bool:
    since = utcnow() - timedelta(minutes=settings.login_failure_window_minutes)
    base = (
        select(func.count())
        .select_from(LoginAttempt)
        .where(LoginAttempt.succeeded.is_(False), LoginAttempt.attempted_at >= since)
    )
    by_user = db.scalar(base.where(func.lower(LoginAttempt.username) == username.strip().lower())) or 0
    if by_user >= settings.login_max_failures:
        return True
    if ip:
        # An attacker cycling usernames from one address is limited too (higher threshold).
        by_ip = db.scalar(base.where(LoginAttempt.ip == ip)) or 0
        if by_ip >= settings.login_max_failures * 4:
            return True
    return False


def authenticate(db: Session, settings: Settings, username: str, password: str, ip: str | None) -> User:
    username = username.strip()[:64]
    if is_throttled(db, settings, username, ip):
        log.warning("login throttled", extra={"username": username, "ip": ip})
        raise ThrottledError
    user = _find_user(db, username)
    ok = verify_password(user.password_hash if user else None, password)
    if not ok or user is None or not user.is_active:
        db.add(LoginAttempt(username=username, ip=ip, succeeded=False))
        db.commit()
        log.info("login failed", extra={"username": username, "ip": ip})
        raise AuthError
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    user.last_login_at = utcnow()
    db.add(LoginAttempt(username=username, ip=ip, succeeded=True))
    return user


def create_session(
    db: Session, settings: Settings, user: User, ip: str | None, user_agent: str | None
) -> IssuedSession:
    token = new_token()
    csrf = new_token()
    now = utcnow()
    sess = UserSession(
        user_id=user.id,
        token_hash=token_digest(token, settings.app_secret_key.get_secret_value()),
        csrf_token=csrf,
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=settings.session_idle_hours),
        absolute_expires_at=now + timedelta(hours=settings.session_absolute_hours),
        ip=ip,
        user_agent=(user_agent or "")[:512] or None,
    )
    db.add(sess)
    db.commit()
    log.info("login succeeded", extra={"user_id": user.id, "ip": ip})
    return IssuedSession(token=token, csrf_token=csrf, session=sess)


def resolve_session(db: Session, settings: Settings, token: str | None) -> UserSession | None:
    """Return the valid session for a cookie token and slide its idle expiry, or None."""
    if not token or len(token) > 128:
        return None
    digest = token_digest(token, settings.app_secret_key.get_secret_value())
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == digest))
    if sess is None:
        return None
    now = utcnow()
    if sess.expires_at <= now or sess.absolute_expires_at <= now or not sess.user.is_active:
        db.delete(sess)
        db.commit()
        return None
    # Slide the idle timeout at most once a minute to avoid a write per request.
    if now - sess.last_seen_at > timedelta(minutes=1):
        sess.last_seen_at = now
        sess.expires_at = min(now + timedelta(hours=settings.session_idle_hours), sess.absolute_expires_at)
        db.commit()
    return sess


def revoke_session(db: Session, sess: UserSession) -> None:
    db.delete(sess)
    db.commit()


def change_password(db: Session, user: User, current: str, new: str, keep_session_id: int | None) -> None:
    if not verify_password(user.password_hash, current):
        raise AuthError
    problem = password_problem(new, user.username)
    if problem:
        raise ValueError(problem)
    user.password_hash = hash_password(new)
    user.password_changed_at = utcnow()
    # Sign out every other session of this user.
    stmt = delete(UserSession).where(UserSession.user_id == user.id)
    if keep_session_id is not None:
        stmt = stmt.where(UserSession.id != keep_session_id)
    db.execute(stmt)
    db.commit()
    log.info("password changed", extra={"user_id": user.id})


def set_password(db: Session, username: str, new: str) -> None:
    """Administrative reset (CLI). Revokes all sessions of the user."""
    user = _find_user(db, username)
    if user is None:
        raise LookupError(f"No user named {username!r}")
    problem = password_problem(new, user.username)
    if problem:
        raise ValueError(problem)
    user.password_hash = hash_password(new)
    user.password_changed_at = utcnow()
    user.is_active = True
    db.execute(delete(UserSession).where(UserSession.user_id == user.id))
    db.execute(delete(LoginAttempt).where(func.lower(LoginAttempt.username) == user.username.lower()))
    db.commit()


def ensure_admin(db: Session, settings: Settings) -> str:
    """Create the first administrator if no user exists. Never modifies existing users.

    Returns a short status string for logging.
    """
    if db.scalar(select(func.count()).select_from(User)):
        return "exists"
    if settings.admin_initial_password is None and settings.auth_mode == "none":
        # Without sign-in nobody needs a password; the account still owns sessions, views and read state.
        db.add(User(username=settings.admin_username.strip(), password_hash=NO_PASSWORD, role=ROLE_ADMIN))
        db.commit()
        log.info("administrator created without a password (AUTH_MODE=none)")
        return "created"
    if settings.admin_initial_password is None:
        log.error("no user exists and ADMIN_INITIAL_PASSWORD is not set — nobody can sign in")
        return "missing-password"
    password = settings.admin_initial_password.get_secret_value()
    problem = password_problem(password, settings.admin_username)
    if problem:
        raise ValueError(f"ADMIN_INITIAL_PASSWORD rejected: {problem}")
    db.add(User(username=settings.admin_username.strip(), password_hash=hash_password(password), role=ROLE_ADMIN))
    db.commit()
    log.info("initial administrator created", extra={"username": settings.admin_username})
    return "created"


def open_access_user(db: Session, settings: Settings) -> User:
    """The account every visitor uses when AUTH_MODE=none: the configured admin, else any active admin."""
    user = _find_user(db, settings.admin_username)
    if user is None or not user.is_active or user.role != ROLE_ADMIN:
        user = db.scalar(
            select(User).where(User.role == ROLE_ADMIN, User.is_active.is_(True)).order_by(User.id).limit(1)
        )
    if user is None:
        user = User(username=settings.admin_username.strip(), password_hash=NO_PASSWORD, role=ROLE_ADMIN)
        db.add(user)
        db.commit()
        log.info("administrator created without a password (AUTH_MODE=none)")
    return user


def prune_auth_tables(db: Session) -> None:
    """Remove expired sessions and login attempts older than 30 days."""
    now = utcnow()
    db.execute(delete(UserSession).where((UserSession.expires_at <= now) | (UserSession.absolute_expires_at <= now)))
    db.execute(delete(LoginAttempt).where(LoginAttempt.attempted_at < now - timedelta(days=30)))
    db.commit()
