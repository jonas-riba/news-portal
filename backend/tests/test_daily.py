"""Daily-use features: the "needs attention" list, global search, CSV exports and DACH incident detection."""

from datetime import timedelta

import pytest
import yaml

from app.config import get_settings
from app.incidents.collect import classify_news
from app.models import Incident, Source, TenantItem, Vulnerability
from app.models.base import utcnow
from app.news.sources import default_seed_file, validate_source
from app.services.attention import attention

from .conftest import login
from .test_insights import _matched


def _incident(db, n, country, days_ago=1):
    src = db.query(Source).filter_by(key="inc").one_or_none()
    if src is None:
        src = Source(key="inc", name="inc", kind="rss", section="incidents", url="https://example.com/inc")
        db.add(src)
        db.flush()
    db.add(
        Incident(
            source_id=src.id,
            external_id=f"d{n}",
            kind="attack",
            verification="reported",
            organisation=f"=cmd|' /C calc'!A{n}" if n == 99 else f"Org {n}",
            title=f"Org {n} attacked",
            url=f"https://example.com/{n}",
            country=country,
            disclosed_at=utcnow() - timedelta(days=days_ago),
        )
    )
    db.commit()


def test_attention_lists_what_needs_action_most_urgent_first(db):
    settings = get_settings()
    assert attention(db, settings, 1)["items"] == []  # all clear on an empty portal

    v = _matched(db, days_ago=1)
    v.exploited = True
    db.commit()
    _incident(db, 1, "CH")
    _incident(db, 2, "US")
    a = attention(db, settings, 1)
    keys = [i["key"] for i in a["items"]]
    assert keys[0] == "exploited" and "dach" in keys
    exploited = a["items"][0]
    assert exploited["level"] == "critical" and exploited["count"] == 1
    assert exploited["href"].startswith("/security?exploited=true&triage=open")
    assert next(i for i in a["items"] if i["key"] == "dach")["count"] == 1
    assert a["badges"]["security"] >= 1


def test_attention_endpoint_and_tenant_items(client, db):
    db.add(
        TenantItem(
            kind="issue",
            external_id="EX1",
            title="Outlook down",
            services=["Exchange Online"],
            category="incident",
            status="serviceDegradation",
            is_resolved=False,
        )
    )
    db.commit()
    login(client)
    r = client.get("/api/dashboard/attention").json()
    # the tenant is not configured in tests, so its items are not part of the list
    assert all(i["key"] != "tenant-incidents" for i in r["items"]) and r["badges"]["tenant"] == 0


def test_search_finds_cves_news_incidents_and_products(client, db):
    _matched(db)
    _incident(db, 7, "CH")
    login(client)
    r = client.get("/api/search", params={"q": "cve-2026-2000"}).json()
    assert [c["cve_id"] for c in r["cves"]] == ["CVE-2026-2000"] and r["cves"][0]["relevant"] is True
    r = client.get("/api/search", params={"q": "chrome"}).json()
    assert [p["name"] for p in r["products"]] == ["Google Chrome"]
    assert client.get("/api/search", params={"q": "Org 7"}).json()["incidents"][0]["country"] == "CH"
    assert client.get("/api/search", params={"q": "100%_"}).status_code == 200  # wildcards are escaped
    assert client.get("/api/search", params={"q": "x"}).status_code == 422


def test_csv_exports_follow_filters_and_neutralise_formulas(client, db):
    _matched(db)
    _incident(db, 99, "CH")
    _incident(db, 3, "US")
    login(client)
    r = client.get("/api/vulnerabilities/export.csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    text = r.content.decode("utf-8-sig")
    lines = text.strip().splitlines()
    assert lines[0].startswith("CVE;Title;Severity") and lines[1].startswith("CVE-2026-2000;")
    assert "Google Chrome" in lines[1]
    assert len(client.get("/api/vulnerabilities/export.csv?exploited=true").text.strip().splitlines()) == 1

    text = client.get("/api/incidents/export.csv?dach=true").content.decode("utf-8-sig")
    lines = text.strip().splitlines()
    assert len(lines) == 2 and ";'=cmd|" in lines[1]  # formula prefixed, US incident filtered out


@pytest.mark.parametrize(
    ("title", "default", "expected"),
    [
        ("Cyberangriff trifft Abacus (Update)", "CH", ("attack", "Abacus", "CH")),
        ("Ransomware-Bande bekennt sich zu Angriff auf Zürcher Privatbank", None, ("ransomware", None, "CH")),
        ("Update: Nestlé bestätigt Datenabfluss", None, ("breach", "Nestlé", None)),
        ("Computerschule Bern erleidet Ransomware-Angriff", None, ("ransomware", "Computerschule Bern", "CH")),
        ("Viele Konzernteile betroffen: So massiv war der Cyberangriff auf Ionos", None, ("attack", "Ionos", None)),
        ("Klinikum in Bayern nach Hackerangriff offline", None, ("attack", None, "DE")),
        ("Acme Corp confirms data breach", "CH", ("breach", "Acme Corp", "CH")),
    ],
)
def test_german_and_regional_incident_detection(title, default, expected):
    kind, org, country = classify_news(title, "", default)
    assert kind == expected[0]
    if expected[1]:
        assert org == expected[1]
    assert country == expected[2]


@pytest.mark.parametrize(
    "title",
    [
        "Anzeige: Mit KI zur sicheren Firewall",
        "Einladung zum Webinar: Ransomware-Schutz",
        "Bern erneuert Lizenzen",
        "German police dismantle Chaos ransomware network in 'Operation Checkmate', four arrested in Ukraine",
        "Ransomware-Bande zerschlagen: BKA nimmt Server vom Netz",
        "Hacker hinter Datenleck bei Versicherer festgenommen",
    ],
)
def test_german_non_incidents_are_skipped(title):
    assert classify_news(title, "") is None


def test_seed_registry_is_valid():
    data = yaml.safe_load(default_seed_file().read_text(encoding="utf-8"))
    keys = [e["key"] for e in data["sources"]]
    assert len(keys) == len(set(keys))
    for e in data["sources"]:
        validate_source(
            e["key"],
            e["kind"],
            e["url"],
            list(e.get("default_categories") or []),
            dict(e.get("fetch_config") or {}),
            e.get("section", "news"),
        )
    with pytest.raises(ValueError, match="default_country"):
        validate_source("x-y", "rss", "https://a.example/feed", [], {"default_country": "FR"}, "incidents")


def test_vulnerability_detail_still_served(client, db):
    _matched(db)
    login(client)
    assert client.get("/api/vulnerabilities/CVE-2026-2000").json()["cve_id"] == "CVE-2026-2000"
    assert db.query(Vulnerability).count() == 1


def test_queue_poll_skip_warning_is_filtered():
    import logging

    from app.worker.jobs import _QueuePollSkipFilter

    f = _QueuePollSkipFilter()
    msg = 'Execution of job "%s" skipped: maximum number of running instances reached (%d)'

    def rec(job: str) -> logging.LogRecord:
        return logging.LogRecord("apscheduler.scheduler", logging.WARNING, __file__, 1, msg, (job, 1), None)

    assert not f.filter(rec("run_queue (trigger: interval[0:00:05], next run at: 2026-12-11 03:00:05 CET)"))
    assert f.filter(rec("daily_collection (trigger: cron[hour='6', minute='0'], next run at: 2026-12-12)"))


def test_collection_times_parse_and_validate():
    from app.config import parse_times

    assert parse_times("17:00, 06:00,12:00,06:00") == [(6, 0), (12, 0), (17, 0)]
    assert parse_times("6:30") == [(6, 30)]
    for bad in ("", "25:00", "06:60", "noon", "06"):
        with pytest.raises(ValueError):
            parse_times(bad)


def test_schedule_with_three_times():
    from datetime import UTC, datetime
    from zoneinfo import ZoneInfo

    from app.api.routes.dashboard import next_scheduled_run
    from app.collection.runner import last_scheduled_time
    from app.services.attention import stale_run_hours

    slots = [(6, 0), (12, 0), (17, 0)]
    z = ZoneInfo("Europe/Zurich")
    at = datetime(2026, 12, 8, 13, 0, tzinfo=z)
    assert next_scheduled_run(at, slots, "Europe/Zurich").astimezone(z).hour == 17
    assert last_scheduled_time(at, slots, "Europe/Zurich").astimezone(z).hour == 12
    late = datetime(2026, 12, 8, 22, 0, tzinfo=z)
    nxt = next_scheduled_run(late, slots, "Europe/Zurich").astimezone(z)
    assert (nxt.day, nxt.hour) == (9, 6)
    early = datetime(2026, 12, 8, 5, 0, tzinfo=z)
    prev = last_scheduled_time(early, slots, "Europe/Zurich").astimezone(z)
    assert (prev.day, prev.hour) == (7, 17)
    assert stale_run_hours(slots) == 19  # longest gap 17:00 → 06:00 = 13 h, plus 6 h slack
    assert stale_run_hours([(6, 0)]) == 30  # one daily run: as before
    tz = "Europe/Zurich"
    assert last_scheduled_time(at.astimezone(UTC), slots, tz) == last_scheduled_time(at, slots, tz)


def test_catch_up_uses_the_latest_slot(db):
    from datetime import UTC, datetime

    from app.collection.runner import catch_up_if_missed
    from app.models import CollectionRun

    slots = [(6, 0), (12, 0), (17, 0)]
    db.add(CollectionRun(trigger="scheduled", status="succeeded", queued_at=datetime(2026, 12, 8, 5, 0, tzinfo=UTC)))
    db.commit()
    # 14:00 Zurich: the 06:00 run happened, the 12:00 run is missing → one catch-up run
    run = catch_up_if_missed(db, slots, "Europe/Zurich", now=datetime(2026, 12, 8, 13, 0, tzinfo=UTC))
    assert run is not None and run.trigger == "catch-up"


def test_one_scheduler_job_per_collection_time():
    from apscheduler.schedulers.background import BackgroundScheduler

    from app.config import get_settings
    from app.worker.jobs import register_jobs

    settings = get_settings().model_copy(update={"collection_times": "06:00,12:00,17:00"})
    sched = BackgroundScheduler(timezone="Europe/Zurich")
    register_jobs(sched, settings)
    ids = {j.id for j in sched.get_jobs()}
    assert {"collection_0600", "collection_1200", "collection_1700"} <= ids
