"""FastAPI application factory: API routers, security headers, compiled SPA."""

from __future__ import annotations

import logging
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app import __version__
from app.api.routes import (
    auth,
    collection,
    dashboard,
    incidents,
    insights,
    news,
    notifications,
    patch_tuesday,
    products,
    retention,
    search,
    sla,
    sources,
    system,
    tenant,
    vulnerabilities,
)
from app.config import Settings, get_settings
from app.logging_setup import configure_logging

# style-src allows inline styles: the dialog library (Radix) injects a small <style> element to lock page
# scrolling. Scripts remain restricted to the site's own files.
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)


class SecurityHeaders(BaseHTTPMiddleware):
    def __init__(self, app, settings: Settings) -> None:  # type: ignore[no-untyped-def]
        super().__init__(app)
        self.hsts = settings.cookie_secure

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        h = response.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        h.setdefault("Content-Security-Policy", CSP)
        if self.hsts:
            h.setdefault("Strict-Transport-Security", "max-age=31536000")
        if request.url.path.startswith("/api/"):
            h.setdefault("Cache-Control", "no-store")
        return response


def _mount_spa(app: FastAPI, static_dir: Path) -> None:
    index = static_dir / "index.html"
    if not index.is_file():
        return  # API-only (development with the Vite dev server, or tests)
    assets = static_dir / "assets"
    if assets.is_dir():
        app.mount("/assets", StaticFiles(directory=assets), name="assets")
    root = static_dir.resolve()

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str) -> Response:
        if path.startswith("api/") or path == "api":
            return JSONResponse({"detail": "Not Found"}, status_code=404)
        candidate = (root / path).resolve()
        # Serve real top-level files (favicon …) but never escape the static directory.
        if path and candidate.is_file() and root in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(index, headers={"Cache-Control": "no-cache"})


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)
    if settings.auth_mode == "none":
        logging.getLogger(__name__).warning(
            "AUTH_MODE=none: the portal has no sign-in; every visitor is the administrator. "
            "Make sure only the authenticating proxy can reach the web port."
        )
    docs = settings.app_env != "production"
    app = FastAPI(
        title="Microsoft Intelligence Portal",
        version=__version__,
        docs_url="/api/docs" if docs else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if docs else None,
    )
    app.add_middleware(SecurityHeaders, settings=settings)
    app.include_router(system.router)
    app.include_router(auth.router)
    app.include_router(dashboard.router)
    app.include_router(news.router)
    app.include_router(sources.router)
    app.include_router(collection.router)
    app.include_router(vulnerabilities.router)
    app.include_router(products.router)
    app.include_router(incidents.router)
    app.include_router(notifications.router)
    app.include_router(patch_tuesday.router)
    app.include_router(sla.router)
    app.include_router(retention.router)
    app.include_router(tenant.router)
    app.include_router(insights.router)
    app.include_router(search.router)
    _mount_spa(app, settings.static_dir)
    return app
