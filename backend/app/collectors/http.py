"""Polite, resilient HTTP fetching shared by all collectors.

- connect/read timeouts on every request
- retries with exponential backoff and jitter on network errors, 429 and 5xx
  (honouring Retry-After), never on other 4xx
- per-host minimum interval between requests (rate limiting)
- conditional GET (ETag / Last-Modified) so unchanged feeds cost almost nothing
- response size cap
"""

from __future__ import annotations

import logging
import random
import threading
import time
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import httpx

from app import __version__

log = logging.getLogger(__name__)

USER_AGENT = f"M365IntelligencePortal/{__version__} (+self-hosted; Microsoft news & vulnerability monitor)"
RETRY_STATUS = {429, 500, 502, 503, 504}


class FetchError(Exception):
    """The resource could not be fetched (after retries)."""


@dataclass
class FetchResult:
    url: str  # final URL after redirects
    status: int
    content: bytes
    etag: str | None
    last_modified: str | None

    @property
    def not_modified(self) -> bool:
        return self.status == 304


def _https_only(request: httpx.Request) -> None:
    """Every request — including each redirect hop — must use https (no downgrade to plain http)."""
    if request.url.scheme != "https":
        raise FetchError(f"refusing non-https request: {request.url}")


class Fetcher:
    def __init__(
        self,
        *,
        timeout: float = 30.0,
        max_attempts: int = 4,
        backoff_base: float = 2.0,
        backoff_max: float = 60.0,
        min_interval: float = 1.0,
        max_bytes: int = 25 * 1024 * 1024,
        transport: httpx.BaseTransport | None = None,
        sleep=time.sleep,  # injectable for tests
    ) -> None:
        self.max_attempts = max_attempts
        self.backoff_base = backoff_base
        self.backoff_max = backoff_max
        self.min_interval = min_interval
        self.max_bytes = max_bytes
        self.sleep = sleep
        self._last_request: dict[str, float] = {}
        self._lock = threading.Lock()
        self.client = httpx.Client(
            timeout=httpx.Timeout(timeout, connect=10.0),
            follow_redirects=True,
            max_redirects=5,
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip, deflate"},
            transport=transport,
            event_hooks={"request": [_https_only]},
        )

    def close(self) -> None:
        self.client.close()

    def __enter__(self) -> Fetcher:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _throttle(self, url: str) -> None:
        host = urlsplit(url).netloc
        with self._lock:
            wait = self._last_request.get(host, 0.0) + self.min_interval - time.monotonic()
            if wait > 0:
                self.sleep(wait)
            self._last_request[host] = time.monotonic()

    def _retry_delay(self, attempt: int, response: httpx.Response | None) -> float:
        if response is not None and (ra := response.headers.get("retry-after")):
            try:
                return min(float(ra), self.backoff_max)
            except ValueError:
                try:
                    return min(max(0.0, parsedate_to_datetime(ra).timestamp() - time.time()), self.backoff_max)
                except (TypeError, ValueError):
                    pass
        delay = min(self.backoff_base * (2 ** (attempt - 1)), self.backoff_max)
        return delay * (0.75 + random.random() * 0.5)  # noqa: S311 — jitter, not crypto

    def get(
        self,
        url: str,
        *,
        etag: str | None = None,
        last_modified: str | None = None,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> FetchResult:
        req_headers = dict(headers or {})
        if etag:
            req_headers["If-None-Match"] = etag
        if last_modified:
            req_headers["If-Modified-Since"] = last_modified
        last_error = "unknown error"
        for attempt in range(1, self.max_attempts + 1):
            self._throttle(url)
            response: httpx.Response | None = None
            try:
                with self.client.stream("GET", url, params=params, headers=req_headers) as response:
                    if response.status_code in RETRY_STATUS:
                        last_error = f"HTTP {response.status_code}"
                    elif response.status_code >= 400:
                        raise FetchError(f"HTTP {response.status_code} for {url}")
                    else:
                        chunks: list[bytes] = []
                        size = 0
                        for chunk in response.iter_bytes():
                            size += len(chunk)
                            if size > self.max_bytes:
                                raise FetchError(f"response larger than {self.max_bytes} bytes: {url}")
                            chunks.append(chunk)
                        return FetchResult(
                            url=str(response.url),
                            status=response.status_code,
                            content=b"".join(chunks),
                            etag=response.headers.get("etag"),
                            last_modified=response.headers.get("last-modified"),
                        )
            except httpx.TransportError as e:  # timeouts, connection errors, protocol errors
                last_error = f"{type(e).__name__}: {e}".strip()
                response = None
            if attempt < self.max_attempts:
                delay = self._retry_delay(attempt, response)
                log.warning(
                    "fetch failed, retrying",
                    extra={"url": url, "attempt": attempt, "error": last_error, "retry_in_s": round(delay, 1)},
                )
                self.sleep(delay)
        raise FetchError(f"{last_error} for {url} after {self.max_attempts} attempts")
