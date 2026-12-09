"""Sign in with Microsoft (Entra ID, OpenID Connect authorization code flow with PKCE).

1. /api/auth/entra/start   → random state, nonce and PKCE verifier in a short-lived, HMAC-signed,
                             HttpOnly cookie; redirect to login.microsoftonline.com/<tenant>/…/authorize.
2. /api/auth/entra/callback → state must equal the cookie; the code is redeemed (client secret + PKCE
                             verifier); the ID token is validated: RS256 signature against the tenant's
                             published keys, issuer = the configured tenant, audience = the client id,
                             expiry, nonce. Then the app roles decide access:
                               ENTRA_ADMIN_ROLE  (default Portal.Admin)  → role "admin"
                               ENTRA_READER_ROLE (default Portal.Reader) → role "viewer" (read-only)
                               neither → access denied.
Users are keyed by the Entra object id (oid); their role is refreshed at every sign-in. Local accounts
(the bootstrap admin) keep working as break-glass access.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.collectors.http import USER_AGENT
from app.config import Settings
from app.models import ROLE_ADMIN, ROLE_VIEWER, User
from app.models.base import utcnow

log = logging.getLogger(__name__)

LOGIN = "https://login.microsoftonline.com"
FLOW_COOKIE = "mip_entra_flow"
FLOW_MAX_AGE = 600  # seconds to complete the Microsoft sign-in
UNUSABLE_PASSWORD = "!entra"  # noqa: S105 — a marker, not a secret: never verifies (not an argon2 hash)


class EntraError(Exception):
    """Sign-in failed; the message is safe to show to the user."""


def enabled(settings: Settings) -> bool:
    return settings.entra_login and settings.microsoft_configured


# --- signed flow cookie -----------------------------------------------------------------------------


def _key(settings: Settings) -> bytes:
    return hashlib.sha256(b"entra-flow:" + settings.app_secret_key.get_secret_value().encode()).digest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def seal(settings: Settings, payload: dict[str, Any]) -> str:
    body = _b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64(hmac.new(_key(settings), body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def unseal(settings: Settings, value: str | None) -> dict[str, Any] | None:
    if not value or "." not in value:
        return None
    body, sig = value.rsplit(".", 1)
    expected = _b64(hmac.new(_key(settings), body.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        data = json.loads(_unb64(body))
    except (ValueError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or float(data.get("exp", 0)) < time.time():
        return None
    return data


# --- flow -------------------------------------------------------------------------------------------


@dataclass
class Start:
    url: str
    cookie: str


def start(settings: Settings, redirect_uri: str, next_path: str = "/") -> Start:
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    challenge = _b64(hashlib.sha256(verifier.encode()).digest())
    if not next_path.startswith("/") or next_path.startswith("//"):
        next_path = "/"
    cookie = seal(
        settings,
        {"state": state, "nonce": nonce, "verifier": verifier, "next": next_path, "exp": time.time() + FLOW_MAX_AGE},
    )
    query = urlencode(
        {
            "client_id": settings.ms_client_id,
            "response_type": "code",
            "redirect_uri": redirect_uri,
            "response_mode": "query",
            "scope": "openid profile email",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "prompt": "select_account",
        }
    )
    return Start(url=f"{LOGIN}/{settings.ms_tenant_id}/oauth2/v2.0/authorize?{query}", cookie=cookie)


_jwks_lock = threading.Lock()
_jwks_cache: dict[str, tuple[float, jwt.PyJWKClient]] = {}


def _jwks(settings: Settings) -> jwt.PyJWKClient:
    url = f"{LOGIN}/{settings.ms_tenant_id}/discovery/v2.0/keys"
    with _jwks_lock:
        hit = _jwks_cache.get(url)
        if hit is None or hit[0] < time.time() - 86400:
            hit = (time.time(), jwt.PyJWKClient(url, cache_keys=True, lifespan=86400, timeout=15))
            _jwks_cache[url] = hit
        return hit[1]


def redeem_code(
    settings: Settings, code: str, verifier: str, redirect_uri: str, transport: httpx.BaseTransport | None = None
) -> str:
    """Exchange the authorization code for tokens; returns the raw ID token."""
    try:
        with httpx.Client(timeout=20.0, transport=transport, headers={"User-Agent": USER_AGENT}) as client:
            r = client.post(
                f"{LOGIN}/{settings.ms_tenant_id}/oauth2/v2.0/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": settings.ms_client_id,
                    "client_secret": settings.ms_client_secret.get_secret_value() if settings.ms_client_secret else "",
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                    "scope": "openid profile email",
                },
            )
    except httpx.HTTPError as e:
        raise EntraError(f"Microsoft sign-in is not reachable ({type(e).__name__}).") from e
    try:
        body = r.json()
    except ValueError:
        body = {}
    if r.status_code != 200 or "id_token" not in body:
        desc = str(body.get("error_description") or body.get("error") or f"HTTP {r.status_code}")
        log.warning("entra code redemption failed", extra={"error": desc.splitlines()[0][:300]})
        raise EntraError(
            "Microsoft did not accept the sign-in. Try again; if it keeps failing, check the app registration."
        )
    return str(body["id_token"])


def validate_id_token(settings: Settings, id_token: str, nonce: str, key: Any = None) -> dict[str, Any]:
    """Signature, issuer, audience, expiry and nonce. `key` is injectable for tests."""
    try:
        signing_key = key if key is not None else _jwks(settings).get_signing_key_from_jwt(id_token).key
        claims = jwt.decode(
            id_token,
            signing_key,
            algorithms=["RS256"],
            audience=settings.ms_client_id,
            issuer=f"{LOGIN}/{_tenant_guid(settings, id_token)}/v2.0",
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            leeway=120,
        )
    except jwt.PyJWTError as e:
        log.warning("entra id token rejected", extra={"error": type(e).__name__})
        raise EntraError("The sign-in response could not be verified.") from e
    if not hmac.compare_digest(str(claims.get("nonce") or ""), nonce):
        raise EntraError("The sign-in response could not be verified.")
    return claims


def _tenant_guid(settings: Settings, id_token: str) -> str:
    """Issuer check: the token's tid must be the configured tenant (GUID), or — when MS_TENANT_ID is a
    domain name — the tid stated in the (not yet verified) token, which signature + audience then bind."""
    configured = settings.ms_tenant_id or ""
    if _is_guid(configured):
        return configured.lower()
    unverified = jwt.decode(id_token, options={"verify_signature": False})
    tid = str(unverified.get("tid") or "")
    if not _is_guid(tid):
        raise EntraError("The sign-in response could not be verified.")
    return tid.lower()


def _is_guid(v: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", v))


def role_from_claims(settings: Settings, claims: dict[str, Any]) -> str | None:
    roles = {str(r) for r in claims.get("roles") or []}
    if settings.entra_admin_role in roles:
        return ROLE_ADMIN
    if settings.entra_reader_role in roles:
        return ROLE_VIEWER
    return None


def upsert_user(db: Session, settings: Settings, claims: dict[str, Any]) -> User:
    oid = str(claims.get("oid") or "")
    if not oid:
        raise EntraError("The sign-in response did not identify the user.")
    role = role_from_claims(settings, claims)
    if role is None:
        raise EntraError(
            f"Your account has no access to the portal. Ask an administrator to assign you the app role "
            f"“{settings.entra_admin_role}” or “{settings.entra_reader_role}”."
        )
    username = str(claims.get("preferred_username") or claims.get("email") or oid)[:64]
    user = db.scalar(select(User).where(User.external_id == oid))
    if user is None:
        clash = db.scalar(select(User).where(func.lower(User.username) == username.lower()))
        if clash is not None:
            # Never attach a Microsoft identity to an existing local account by name.
            raise EntraError("A local account with the same user name exists. Rename it first.")
        user = User(
            username=username,
            password_hash=UNUSABLE_PASSWORD,
            auth_provider="entra",
            external_id=oid,
            is_active=True,
        )
        db.add(user)
    if not user.is_active:
        raise EntraError("Your portal account is disabled.")
    user.role = role
    user.display_name = str(claims.get("name") or "")[:200] or None
    user.email = str(claims.get("email") or claims.get("preferred_username") or "")[:320] or None
    user.last_login_at = utcnow()
    db.flush()
    return user
