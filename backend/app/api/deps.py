"""Request dependencies (database session, settings) and the cross-site request guard.

The portal has no user accounts: access is controlled in front of it (for example a NetBird proxy).
What remains is protection against *other websites* making changes through a visitor's browser.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.config import Settings, get_settings
from app.db import new_session

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# Every change request of the web app carries this header. Browsers do not let another website set a
# custom header on a cross-origin request without a CORS preflight, which this server never approves,
# and HTML forms cannot set headers at all.
PORTAL_HEADER = "X-Portal-Request"


def get_db() -> Iterator[Session]:
    db = new_session()
    try:
        yield db
    finally:
        db.close()


DbDep = Annotated[Session, Depends(get_db)]
SettingsDep = Annotated[Settings, Depends(get_settings)]


def cross_site_problem(request: Request) -> str | None:
    """Why a change request must be refused as cross-site, or None."""
    if request.method in SAFE_METHODS or not request.url.path.startswith("/api/"):
        return None
    if request.headers.get(PORTAL_HEADER) != "1":
        return f"Missing {PORTAL_HEADER} header"
    site = request.headers.get("sec-fetch-site")
    if site is not None and site not in ("same-origin", "none"):
        return "Cross-site request rejected"
    origin = request.headers.get("origin")
    if origin is not None:
        host = request.headers.get("x-forwarded-host") or request.headers.get("host")
        if urlsplit(origin).netloc != host:
            return "Cross-origin request rejected"
    return None


class CrossSiteGuard(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        problem = cross_site_problem(request)
        if problem:
            return JSONResponse({"detail": problem}, status_code=403)
        return await call_next(request)
