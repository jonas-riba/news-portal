"""News, sources, collection and dashboard endpoints."""

from datetime import timedelta

from sqlalchemy import select

from app.models import Article, CollectionRun, Source
from app.models.base import utcnow

from .conftest import login


def _seed_articles(db):
    s1 = Source(
        key="intune-blog", name="Intune Blog", kind="rss", url="https://example.com/a", default_categories=["intune"]
    )
    s2 = Source(
        key="teams-blog", name="Teams Blog", kind="rss", url="https://example.com/b", default_categories=["teams"]
    )
    db.add_all([s1, s2])
    db.flush()
    now = utcnow()
    rows = [
        (s1, "Autopilot device preparation update", ["intune"], "high", 80, now - timedelta(hours=2)),
        (s1, "Intune retires legacy setting", ["intune"], "critical", 95, now - timedelta(days=3)),
        (
            s2,
            "Teams Phone auto attendant improvements",
            ["teams", "teams-phone"],
            "normal",
            60,
            now - timedelta(days=10),
        ),
    ]
    for i, (src, title, cats, imp, rel, pub) in enumerate(rows):
        db.add(
            Article(
                source_id=src.id,
                external_id=str(i),
                title=title,
                normalized_title=title.lower(),
                url=f"https://example.com/{i}",
                canonical_url=f"https://example.com/{i}",
                published_at=pub,
                collected_at=now,
                summary=f"Summary {i}",
                content_text=title,
                content_hash=str(i),
                categories=cats,
                categorisation_confidence=1.0,
                relevance_score=rel,
                importance=imp,
            )
        )
    db.commit()


def test_news_requires_login(client):
    assert client.get("/api/news").status_code == 401


def test_news_list_filters_and_search(client, db):
    _seed_articles(db)
    login(client)
    assert client.get("/api/news").json()["total"] == 3
    assert [a["title"] for a in client.get("/api/news").json()["items"]][0] == "Autopilot device preparation update"
    assert client.get("/api/news", params={"category": "teams-phone"}).json()["total"] == 1
    assert client.get("/api/news", params={"source": "intune-blog"}).json()["total"] == 2
    assert client.get("/api/news", params={"importance": ["critical", "high"]}).json()["total"] == 2
    assert client.get("/api/news", params={"q": "auto attendant"}).json()["total"] == 1
    assert client.get("/api/news", params={"min_relevance": 90}).json()["total"] == 1
    since = (utcnow() - timedelta(days=5)).date().isoformat()
    assert client.get("/api/news", params={"date_from": since}).json()["total"] == 2
    page = client.get("/api/news", params={"page_size": 2, "page": 2}).json()
    assert len(page["items"]) == 1 and page["total"] == 3
    rel = client.get("/api/news", params={"sort": "relevance"}).json()["items"]
    assert rel[0]["relevance_score"] == 95


def test_read_and_bookmark_state(client, db):
    _seed_articles(db)
    csrf = login(client)
    aid = db.scalar(select(Article.id).where(Article.external_id == "0"))
    r = client.post(
        f"/api/news/{aid}/state", json={"is_read": True, "is_bookmarked": True}, headers={"X-CSRF-Token": csrf}
    )
    assert r.status_code == 200 and r.json()["is_read"] and r.json()["is_bookmarked"]
    assert client.get("/api/news", params={"status": "unread"}).json()["total"] == 2
    assert client.get("/api/news", params={"bookmarked": True}).json()["total"] == 1
    r = client.post(f"/api/news/{aid}/state", json={"is_bookmarked": False}, headers={"X-CSRF-Token": csrf})
    assert r.json()["is_read"] and not r.json()["is_bookmarked"]
    assert (
        client.post("/api/news/999999/state", json={"is_read": True}, headers={"X-CSRF-Token": csrf}).status_code == 404
    )
    assert client.post(f"/api/news/{aid}/state", json={"is_read": True}).status_code == 403  # CSRF


def test_mark_read_by_filter(client, db):
    _seed_articles(db)
    csrf = login(client)
    r = client.post("/api/news/mark-read", json={"source": ["intune-blog"]}, headers={"X-CSRF-Token": csrf})
    assert r.json() == {"marked": 2}
    assert client.get("/api/news", params={"status": "unread"}).json()["total"] == 1


def test_facets(client, db):
    _seed_articles(db)
    login(client)
    f = client.get("/api/news/facets").json()
    counts = {c["key"]: c["count"] for c in f["categories"]}
    assert counts["intune"] == 2 and counts["teams-phone"] == 1
    assert {s["key"]: s["count"] for s in f["sources"]} == {"intune-blog": 2, "teams-blog": 1}


def test_sources_crud_and_validation(client, db):
    csrf = login(client)
    h = {"X-CSRF-Token": csrf}
    body = {
        "key": "windows-health",
        "name": "Windows release health",
        "kind": "rss",
        "url": "https://example.com/feed",
        "default_categories": ["windows"],
        "fetch_config": {"max_age_days": 90},
    }
    r = client.post("/api/sources", json=body, headers=h)
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    assert client.post("/api/sources", json=body, headers=h).status_code == 409
    assert (
        client.post("/api/sources", json={**body, "key": "x2", "url": "http://insecure.example"}, headers=h).status_code
        == 422
    )
    assert (
        client.post("/api/sources", json={**body, "key": "x3", "default_categories": ["nope"]}, headers=h).status_code
        == 422
    )
    assert client.post("/api/sources", json={**body, "key": "x4", "kind": "ftp"}, headers=h).status_code == 422
    r = client.patch(f"/api/sources/{sid}", json={"enabled": False, "name": "Renamed"}, headers=h)
    assert r.json()["enabled"] is False and r.json()["name"] == "Renamed"
    assert (
        client.patch(f"/api/sources/{sid}", json={"fetch_config": {"max_age_days": -1}}, headers=h).status_code == 422
    )
    assert client.delete(f"/api/sources/{sid}", headers=h).status_code == 204
    assert client.get("/api/sources").json() == []


def test_manual_collection_trigger(client, db):
    csrf = login(client)
    h = {"X-CSRF-Token": csrf}
    r = client.post("/api/collection/runs", headers=h)
    assert r.status_code == 202 and r.json()["status"] == "queued" and r.json()["trigger"] == "manual"
    assert client.post("/api/collection/runs", headers=h).status_code == 409
    runs = client.get("/api/collection/runs").json()
    assert len(runs) == 1
    detail = client.get(f"/api/collection/runs/{runs[0]['id']}").json()
    assert detail["steps"] == []
    assert client.post("/api/collection/runs").status_code == 403  # CSRF


def test_dashboard(client, db):
    _seed_articles(db)
    db.add(
        CollectionRun(
            trigger="scheduled",
            status="succeeded",
            started_at=utcnow(),
            finished_at=utcnow(),
            stats={"news": {"new": 3}},
        )
    )
    db.commit()
    login(client)
    d = client.get("/api/dashboard").json()
    assert d["news"]["new_today"] == 2  # the 10-day-old article was collected today but is not new news
    assert d["news"]["unread"] == 3 and d["news"]["important_unread"] == 2
    assert d["vulnerabilities"]["new_today"] == 0 and d["vulnerabilities"]["latest_exploited"] == []
    assert d["collection"]["last_success"]["status"] == "succeeded"
    assert d["collection"]["schedule"] == "daily 06:00, 12:00, 17:00 Europe/Zurich"
    assert [a["importance"] for a in d["latest_important"]] == ["high", "critical"]


def test_next_scheduled_run_handles_dst():
    from datetime import datetime
    from zoneinfo import ZoneInfo

    from app.api.routes.dashboard import next_scheduled_run

    z = ZoneInfo("Europe/Zurich")
    before = datetime(2026, 3, 28, 7, 0, tzinfo=z)  # day before the switch to summer time
    nxt = next_scheduled_run(before, [(6, 0)], "Europe/Zurich")
    assert nxt.astimezone(z).hour == 6 and nxt.astimezone(z).day == 29
