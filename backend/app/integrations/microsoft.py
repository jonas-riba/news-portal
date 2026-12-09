"""Read-only access to the own Microsoft 365 tenant with one Entra ID app registration.

Client-credentials (application) tokens:
- Microsoft Graph   scope https://graph.microsoft.com/.default
    ServiceHealth.Read.All                    /admin/serviceAnnouncement/issues
    ServiceMessage.Read.All                   /admin/serviceAnnouncement/messages
    DeviceManagementManagedDevices.Read.All   /deviceManagement/managedDevices, /deviceManagement/detectedApps
- Microsoft Defender for Endpoint  scope https://api.securitycenter.microsoft.com/.default
    Vulnerability.Read.All                    /api/vulnerabilities/machinesVulnerabilities

Every request is a GET through the shared Fetcher (https only, retries with Retry-After, size cap).
Tokens are kept in memory for their lifetime only and never logged.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.collectors.http import USER_AGENT, Fetcher, FetchError
from app.config import Settings

log = logging.getLogger(__name__)

GRAPH = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
DEFENDER = "https://api.security.microsoft.com/api"
DEFENDER_SCOPE = "https://api.securitycenter.microsoft.com/.default"
LOGIN = "https://login.microsoftonline.com"

PERMISSION_HINTS = {
    "/admin/serviceAnnouncement/issues": "ServiceHealth.Read.All",
    "/admin/serviceAnnouncement/messages": "ServiceMessage.Read.All",
    "/deviceManagement/": "DeviceManagementManagedDevices.Read.All",
    "/vulnerabilities/": "Vulnerability.Read.All (WindowsDefenderATP API)",
}


class NotConfigured(Exception):
    pass


def _hint(url: str) -> str:
    for part, perm in PERMISSION_HINTS.items():
        if part in url:
            return f" — check that the app registration has the application permission {perm} with admin consent"
    return ""


class MicrosoftClient:
    def __init__(
        self,
        settings: Settings,
        fetcher: Fetcher,
        token_transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not settings.microsoft_configured:
            raise NotConfigured("MS_TENANT_ID, MS_CLIENT_ID and MS_CLIENT_SECRET are not set")
        self.settings = settings
        self.fetcher = fetcher
        self.token_transport = token_transport
        self._tokens: dict[str, tuple[str, float]] = {}

    def token(self, scope: str) -> str:
        cached = self._tokens.get(scope)
        if cached and cached[1] > time.monotonic() + 60:
            return cached[0]
        s = self.settings
        url = f"{LOGIN}/{s.ms_tenant_id}/oauth2/v2.0/token"
        data = {
            "grant_type": "client_credentials",
            "client_id": s.ms_client_id or "",
            "client_secret": s.ms_client_secret.get_secret_value() if s.ms_client_secret else "",
            "scope": scope,
        }
        try:
            with httpx.Client(
                timeout=20.0, transport=self.token_transport, headers={"User-Agent": USER_AGENT}
            ) as client:
                r = client.post(url, data=data)
        except httpx.HTTPError as e:
            raise FetchError(f"Entra ID token endpoint not reachable: {type(e).__name__}") from e
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code != 200 or "access_token" not in body:
            # error_description never contains the secret; keep the first line (it has the AADSTS code).
            desc = str(body.get("error_description") or body.get("error") or f"HTTP {r.status_code}")
            raise FetchError(f"Entra ID refused the token request: {desc.splitlines()[0][:300]}")
        self._tokens[scope] = (body["access_token"], time.monotonic() + float(body.get("expires_in", 3599)))
        return body["access_token"]

    def get_json(self, url: str, scope: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self.token(scope)}", "Accept": "application/json"}
        try:
            res = self.fetcher.get(url, params=params, headers=headers)
        except FetchError as e:
            msg = str(e)
            if "HTTP 401" in msg or "HTTP 403" in msg:
                raise FetchError(f"{msg.split(' for ')[0]} for {urlsplit(url).path}{_hint(url)}") from e
            raise
        try:
            data = json.loads(res.content)
        except ValueError as e:
            raise FetchError(f"unexpected non-JSON answer from {urlsplit(url).path}") from e
        if not isinstance(data, dict):
            raise FetchError(f"unexpected answer from {urlsplit(url).path}")
        return data

    def get_all(
        self, url: str, scope: str, params: dict[str, str] | None = None, max_pages: int = 100
    ) -> list[dict[str, Any]]:
        """All items of an OData collection, following @odata.nextLink on the same host only."""
        host = urlsplit(url).netloc
        items: list[dict[str, Any]] = []
        next_url: str | None = url
        page_params = params
        for _ in range(max_pages):
            if next_url is None:
                break
            data = self.get_json(next_url, scope, page_params)
            page_params = None  # the next link already contains the query
            value = data.get("value")
            if not isinstance(value, list):
                raise FetchError(f"unexpected answer from {urlsplit(next_url).path}: no 'value' list")
            items.extend(v for v in value if isinstance(v, dict))
            nl = data.get("@odata.nextLink")
            if nl and (urlsplit(nl).scheme != "https" or urlsplit(nl).netloc != host):
                raise FetchError("refusing a paging link to another host")
            next_url = nl
        else:
            if next_url:
                log.warning("paging stopped at the page limit", extra={"path": urlsplit(url).path, "pages": max_pages})
        return items

    # --- convenience --------------------------------------------------------------------------------
    def graph(self, path: str, params: dict[str, str] | None = None, max_pages: int = 100) -> list[dict[str, Any]]:
        return self.get_all(f"{GRAPH}{path}", GRAPH_SCOPE, params, max_pages)

    def defender(self, path: str, params: dict[str, str] | None = None, max_pages: int = 200) -> list[dict[str, Any]]:
        return self.get_all(f"{DEFENDER}{path}", DEFENDER_SCOPE, params, max_pages)
