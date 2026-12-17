"""M9 hardening: other websites cannot make changes, third-party links are restricted to http(s)."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select

from app.collectors.base import CollectedItem
from app.incidents.collect import parse_hibp, parse_ransomware_live
from app.models import Article, Source
from app.news.ingest import ingest_items
from app.news.text import is_web_url
from app.vulns.derive import derive

SAFE = {"GET", "HEAD", "OPTIONS"}


def _api_routes(app):
    # FastAPI wraps included routers; the OpenAPI schema lists every operation reliably.
    for path, ops in app.openapi()["paths"].items():
        if path.startswith("/api/"):
            for method in ops:
                yield method.upper(), path


def _url(path: str) -> str:
    url = path.replace("{", "").replace("}", "")  # path params become literal ids; the guard runs first
    return "/".join("1" if part.endswith("_id") or part == "id" else part for part in url.split("/"))


def test_no_sign_in_routes_remain(client):
    paths = {p for _, p in _api_routes(client.app)}
    assert not any(p.startswith("/api/auth") for p in paths)
    assert client.get("/api/system/status").status_code == 200  # no session needed


def test_every_change_route_refuses_other_websites(client):
    checked = 0
    for method, path in _api_routes(client.app):
        if method in SAFE:
            continue
        # no portal header (an HTML form or a simple cross-site fetch)
        r = client.request(method, _url(path), json={}, headers={"X-Portal-Request": ""})
        assert r.status_code == 403, f"{method} {path} answered {r.status_code} without the portal header"
        # the header, but from another site
        r = client.request(method, _url(path), json={}, headers={"Origin": "https://evil.example"})
        assert r.status_code == 403, f"{method} {path} answered {r.status_code} for another origin"
        r = client.request(method, _url(path), json={}, headers={"Sec-Fetch-Site": "cross-site"})
        assert r.status_code == 403, f"{method} {path} answered {r.status_code} for a cross-site fetch"
        checked += 1
    assert checked > 15


def test_same_origin_changes_are_accepted(client):
    headers = {"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"}
    assert client.post("/api/collection/runs", headers=headers).status_code == 202


def test_hsts_only_over_https(client):
    assert "strict-transport-security" not in client.get("/api/health/live").headers
    from fastapi.testclient import TestClient

    with TestClient(client.app, base_url="https://testserver") as c:  # what uvicorn reports behind HTTPS
        assert "max-age" in c.get("/api/health/live").headers.get("strict-transport-security", "")


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://example.com/a", True),
        ("http://example.com", True),
        ("javascript:alert(1)", False),
        ("JAVASCRIPT:alert(1)", False),
        ("data:text/html,<script>alert(1)</script>", False),
        ("//evil.example/x", False),
        ("/relative", False),
        ("https://", False),
        (None, False),
        ("https://[bad", False),
    ],
)
def test_is_web_url(url, ok):
    assert is_web_url(url) is ok


def test_news_items_with_unsafe_links_are_skipped(db):
    src = Source(key="t", name="T", kind="rss", url="https://example.com/feed")
    db.add(src)
    db.commit()
    now = datetime(2026, 12, 8, tzinfo=UTC)
    items = [
        CollectedItem(external_id="1", title="Intune update one", url="javascript:alert(1)", published_at=now),
        CollectedItem(external_id="2", title="Intune update two", url="https://example.com/2", published_at=now),
    ]
    ingest_items(db, src, items, now=now)
    db.commit()
    assert db.scalar(select(func.count()).select_from(Article)) == 1


def test_incident_links_are_safe():
    now = datetime(2026, 12, 8, 12, tzinfo=UTC)
    victim = {"victim": "Acme", "group": "x", "discovered": "2026-12-08 10:00:00", "url": "javascript:alert(1)"}
    assert parse_ransomware_live([victim], 30, now)[0].url == "https://www.ransomware.live/"
    breach = {"Name": "a/../b?c", "Title": "A", "AddedDate": "2026-12-01T00:00:00Z", "PwnCount": 5}
    assert parse_hibp([breach], 30, now)[0].url == "https://haveibeenpwned.com/Breach/a%2F..%2Fb%3Fc"


def test_vulnerability_references_are_filtered():
    out = derive(
        {
            "nvd": {
                "references": [
                    {"url": "javascript:alert(1)", "source": "x"},
                    {"url": "https://vendor.example/advisory", "source": "x"},
                ]
            },
            "msrc": {"patches": [{"kb": "KB1", "url": "data:text/html,x"}]},
        }
    )
    assert [r["url"] for r in out["references"]] == ["https://vendor.example/advisory"]
    assert out["patches"][0]["url"] is None


def test_fetcher_refuses_redirect_to_plain_http():
    import httpx

    from app.collectors.http import Fetcher, FetchError

    def handler(req):
        if req.url.host == "a.example":
            return httpx.Response(302, headers={"Location": "http://b.example/x"})
        return httpx.Response(200, content=b"ok")

    with Fetcher(transport=httpx.MockTransport(handler), sleep=lambda s: None, max_attempts=1, min_interval=0) as f:
        with pytest.raises(FetchError, match="non-https"):
            f.get("https://a.example/")
