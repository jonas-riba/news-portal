"""Cyberattack overview: parsers (real samples from 2026-12-08), classification, collection, API."""

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
from sqlalchemy import func, select

from app.collection.runner import enqueue_run, process_queue
from app.collectors.http import Fetcher
from app.incidents.collect import classify_news, parse_hibp, parse_ransomware_live
from app.models import Incident, Source

from .conftest import login

FIX = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)


def test_hibp_keeps_recent_real_breaches_only():
    data = json.loads((FIX / "hibp_breaches_sample.json").read_text(encoding="utf-8"))
    items = parse_hibp(data, 365, NOW)
    names = {i.external_id for i in items}
    assert any("DoorDash" in n for n in names)
    assert all(i.kind == "breach" and i.records_affected for i in items)
    # fabricated, spam-list and the oldest (years old) breach are excluded
    assert len(items) == 3
    assert items[0].url.startswith("https://haveibeenpwned.com/Breach/")


def test_ransomware_claims_are_marked_as_claims():
    data = json.loads((FIX / "ransomware_live_sample.json").read_text(encoding="utf-8"))
    items = parse_ransomware_live(data, 120, NOW)
    assert items and all(i.verification == "claimed" and i.threat_actor for i in items)
    assert "claimed by the" in items[0].title
    assert {"DE", "CH"} & {i.country for i in items}
    assert "Not Found" not in {i.sector for i in items}


def test_ransomware_placeholders_are_dropped():
    victim = {"victim": "Acme AG", "group": "x", "discovered": "2026-12-08 10:00:00"}
    victim |= {"activity": "Not Found", "country": ""}
    item = parse_ransomware_live([victim], 30, NOW)[0]
    assert item.sector is None and item.country is None


def test_news_classification():
    assert classify_news("Australia Post discloses data breach affecting 5 million customers", "") == (
        "breach",
        "Australia Post",
        None,
    )
    assert classify_news("Swiss hospital group hit by ransomware attack", "")[0::2] == ("ransomware", "CH")
    assert classify_news("Fortra revokes all Cobalt Strike license keys after cyberattack", "")[1] is None
    assert classify_news("CISA orders feds to mitigate exploited Exchange flaw by Thursday", "") is None
    assert classify_news("Cybersecurity M&A Roundup: 31 Deals Announced in November", "") is None


def _sources(db):
    db.add_all(
        [
            Source(
                key="hibp",
                name="HIBP",
                kind="hibp",
                section="incidents",
                url="https://haveibeenpwned.com/api/v3/breaches",
            ),
            Source(
                key="rl",
                name="ransomware.live",
                kind="ransomware_live",
                section="incidents",
                url="https://api.ransomware.live/v2/recentvictims",
                fetch_config={"max_age_days": 100000},
            ),
            Source(
                key="bc",
                name="BleepingComputer",
                kind="rss",
                section="incidents",
                url="https://www.bleepingcomputer.com/feed/",
                fetch_config={"max_age_days": 100000},
            ),
        ]
    )
    db.commit()


def _factory():
    routes = {
        "https://haveibeenpwned.com/": (FIX / "hibp_breaches_sample.json").read_bytes(),
        "https://api.ransomware.live/": (FIX / "ransomware_live_sample.json").read_bytes(),
        "https://www.bleepingcomputer.com/": (FIX / "bleepingcomputer_sample.xml").read_bytes(),
    }

    def handler(req):
        for prefix, body in routes.items():
            if str(req.url).startswith(prefix):
                return httpx.Response(200, content=body)
        return httpx.Response(404)

    def factory(**kw):
        kw.update(min_interval=0, max_attempts=1)
        return Fetcher(transport=httpx.MockTransport(handler), sleep=lambda s: None, **kw)

    return factory


def test_incidents_are_collected_in_runs_and_idempotent(db):
    _sources(db)
    enqueue_run(db, "manual")
    process_queue(_factory())
    first = db.scalar(select(func.count()).select_from(Incident))
    kinds = dict(db.execute(select(Incident.kind, func.count()).group_by(Incident.kind)).all())
    assert first > 5 and kinds.get("ransomware", 0) == 5 and kinds.get("breach", 0) >= 3
    enqueue_run(db, "manual")
    process_queue(_factory())
    assert db.scalar(select(func.count()).select_from(Incident)) == first  # no duplicates on the next run


def test_incident_api_filters_and_dashboard(client, db):
    _sources(db)
    enqueue_run(db, "manual")
    process_queue(_factory())
    login(client)
    all_ = client.get("/api/incidents").json()
    assert all_["total"] > 5
    dach = client.get("/api/incidents", params={"dach": True}).json()
    assert dach["total"] >= 1 and all(i["country"] in ("CH", "DE", "AT") for i in dach["items"])
    claims = client.get("/api/incidents", params={"kind": "ransomware"}).json()
    assert all(i["verification"] == "claimed" for i in claims["items"])
    assert client.get("/api/incidents", params={"q": "DoorDash"}).json()["total"] >= 1
    f = client.get("/api/incidents/facets").json()
    assert {k["key"] for k in f["kinds"]} >= {"breach", "ransomware"}
    d = client.get("/api/dashboard").json()["incidents"]
    assert "last_7d" in d and len(d["latest"]) <= 6


def test_incident_sources_do_not_feed_microsoft_news(client, db):
    _sources(db)
    enqueue_run(db, "manual")
    process_queue(_factory())
    login(client)
    assert client.get("/api/news").json()["total"] == 0
    assert client.get("/api/news/facets").json()["sources"] == []
