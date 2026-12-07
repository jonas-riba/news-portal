import httpx
import pytest

from app.collectors.http import Fetcher, FetchError


def make(handler, **kw):
    sleeps: list[float] = []
    f = Fetcher(transport=httpx.MockTransport(handler), sleep=sleeps.append, min_interval=0, **kw)
    return f, sleeps


def test_retries_on_5xx_with_backoff_then_succeeds():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(503) if len(calls) < 3 else httpx.Response(200, content=b"ok", headers={"etag": '"v1"'})

    f, sleeps = make(handler)
    r = f.get("https://example.com/feed")
    assert r.content == b"ok" and r.etag == '"v1"' and len(calls) == 3
    assert len(sleeps) == 2 and sleeps[1] > sleeps[0]  # exponential


def test_honours_retry_after():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(429, headers={"retry-after": "7"}) if len(calls) == 1 else httpx.Response(200)

    f, sleeps = make(handler)
    f.get("https://example.com/")
    assert sleeps == [7.0]


def test_no_retry_on_404():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(404)

    f, _ = make(handler)
    with pytest.raises(FetchError, match="404"):
        f.get("https://example.com/missing")
    assert len(calls) == 1


def test_gives_up_after_max_attempts_on_network_errors():
    def handler(req):
        raise httpx.ConnectTimeout("timeout", request=req)

    f, sleeps = make(handler, max_attempts=3)
    with pytest.raises(FetchError, match="after 3 attempts"):
        f.get("https://example.com/")
    assert len(sleeps) == 2


def test_conditional_get():
    def handler(req):
        if req.headers.get("if-none-match") == '"v1"':
            return httpx.Response(304)
        return httpx.Response(200, content=b"x")

    f, _ = make(handler)
    assert f.get("https://example.com/", etag='"v1"').not_modified


def test_response_size_cap():
    f, _ = make(lambda req: httpx.Response(200, content=b"x" * 2000), max_bytes=1000)
    with pytest.raises(FetchError, match="larger"):
        f.get("https://example.com/big")


def test_rate_limit_per_host():
    sleeps: list[float] = []
    f = Fetcher(transport=httpx.MockTransport(lambda r: httpx.Response(200)), sleep=sleeps.append, min_interval=5)
    f.get("https://a.example/1")
    f.get("https://a.example/2")
    f.get("https://b.example/1")
    assert len(sleeps) == 1 and 0 < sleeps[0] <= 5  # only the second request to the same host waited
