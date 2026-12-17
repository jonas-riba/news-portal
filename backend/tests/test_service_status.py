"""Service status: parsers (real samples from 2026-12-17), recorded periods, uptime, API."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import httpx
from sqlalchemy import select

from app.collectors.http import Fetcher
from app.models import ServiceComponent, ServiceStatusPeriod
from app.servicestatus import sources as S
from app.servicestatus.store import apply_reading, check_all, component_history, uptime

FIX = Path(__file__).parent / "fixtures" / "service_status"


def _json(name: str):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


# --- parsers ---------------------------------------------------------------------------------------
def test_statuspage_components_and_incidents():
    r = S.parse_statuspage(_json("ninjaone_summary.json"))
    assert [c.name for c in r.components][:2] == ["United States (US)", "Europe (EU)"]
    assert all(c.status == "operational" for c in r.components)
    assert [i.title for i in r.incidents] == ["Email Delivery Issues"]
    huntress = S.parse_statuspage(_json("huntress_summary.json"))
    assert "Management Portal (huntress.io)" in {c.name for c in huntress.components}


def test_statuspage_states_and_maintenance():
    data = {
        "components": [
            {"id": "g", "name": "Europe", "group": True},
            {"id": "a", "name": "Portal", "status": "partial_outage", "group_id": "g", "position": 1},
            {"id": "b", "name": "API", "status": "under_maintenance", "position": 2},
        ],
        "scheduled_maintenances": [
            {"name": "Upgrade", "status": "in_progress", "scheduled_for": "2026-12-17T10:00:00Z"},
            {"name": "Later", "status": "scheduled"},
            {"name": "Done", "status": "completed"},
        ],
    }
    r = S.parse_statuspage(data)
    assert [(c.name, c.group, c.status) for c in r.components] == [
        ("Portal", "Europe", "partial_outage"),
        ("API", None, "maintenance"),
    ]
    assert [(i.title, i.ongoing) for i in r.incidents] == [("Upgrade", True), ("Later", False)]


def test_microsoft_public_feeds():
    comp, inc = S.parse_ms_post(_json("ms_mac.json"), "m365", "Microsoft 365", "Microsoft 365")
    assert comp.status == "operational" and inc is None
    comps, incs = S.parse_ms_consumer(_json("ms_m365consumer.json"))
    assert "Outlook.com" in {c.name for c in comps} and not incs
    post = {
        "Status": "ServiceDegradation",
        "Title": "Users can't sign in",
        "Message": "<p>We're <b>investigating</b>.</p>",
    }
    comp, inc = S.parse_ms_post(post, "azure", "Azure", "Azure")
    assert comp.status == "degraded" and comp.note == "Users can't sign in"
    assert inc and inc.detail == "We're investigating ."
    assert S.ms_state("ServiceInterruption") == "major_outage"
    assert S.ms_state("Available") == "operational"


def test_azure_devops_maintenance_advisory():
    comp, inc = S.parse_azure_devops(_json("azure_devops_health.json"))
    assert comp.status == "maintenance" and comp.note == "Pipelines (India)"
    down = {
        "status": {"health": "unhealthy", "message": "Outage"},
        "services": [{"id": "Repos", "geographies": [{"name": "Europe", "health": "unhealthy"}]}],
    }
    assert S.parse_azure_devops(down)[0].status == "major_outage"


def test_bitwarden_page_and_feed():
    comps = S.parse_bitwarden_page((FIX / "bitwarden.html").read_bytes())
    eu = [c for c in comps if c.group == "EU Cloud Services"]
    assert [c.name for c in eu] == ["EU Identity Service", "EU RESTful API", "EU Web Vault"]
    assert all(c.status == "operational" for c in comps)
    page = (
        (FIX / "bitwarden.html")
        .read_text(encoding="utf-8")
        .replace(
            "class='operational state icon' data-tooltip='Operational' role='img' tabindex='0' title='Operational'",
            "class='outage state icon' data-tooltip='Outage' role='img' tabindex='0' title='Outage'",
            1,
        )
    )
    assert S.parse_bitwarden_page(page)[0].status == "major_outage"
    feed = S.parse_bitwarden_feed((FIX / "bitwarden_feed.atom").read_bytes())
    assert feed[0].status == "Ended" and not feed[0].ongoing
    assert feed[0].title.startswith("Maintenance Window")


def test_printix_from_tungsten_page():
    r = S.parse_incidentio_widget(_json("tungsten_widget.json"))
    assert [(c.name, c.status) for c in r.components] == [("Printix", "operational")]
    data = _json("tungsten_widget.json")
    pid = r.components[0].key
    data["summary"]["affected_components"] = [{"component_id": pid, "status": "partial_outage"}]
    data["summary"]["ongoing_incidents"] = [
        {
            "name": "Printix printing failures",
            "status": "identified",
            "affected_components": [{"id": pid, "status": "partial_outage"}],
        },
        {
            "name": "TotalAgility slow",
            "status": "investigating",
            "affected_components": [{"id": "other", "status": "degraded_performance"}],
        },
    ]
    r = S.parse_incidentio_widget(data)
    assert r.components[0].status == "partial_outage"
    assert [i.title for i in r.incidents] == ["Printix printing failures"]
    history = S.parse_tungsten_history((FIX / "tungsten_europe_history.rss").read_bytes())
    assert history[0].title == "Printix printing failures" and history[0].status == "Resolved"
    assert not history[0].ongoing and history[0].detail and "Status:" not in history[0].detail


# --- recording and uptime ---------------------------------------------------------------------------
T0 = datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
GAP = timedelta(minutes=15)
PROV = S.Provider("test", "Test", "https://status.example.com", lambda f: S.Reading([]))


def _reading(*states: tuple[str, str]) -> S.Reading:
    return S.Reading([S.ComponentReading(k, k.upper(), None, st) for k, st in states])


def _periods(db, key="a"):
    comp = db.scalar(select(ServiceComponent).where(ServiceComponent.key == key))
    rows = db.scalars(
        select(ServiceStatusPeriod)
        .where(ServiceStatusPeriod.component_id == comp.id)
        .order_by(ServiceStatusPeriod.started_at)
    ).all()
    return comp, [(p.status, p.started_at, p.ended_at) for p in rows]


def test_periods_change_only_on_state_change(db):
    apply_reading(db, PROV, _reading(("a", "operational")), None, T0, GAP)
    apply_reading(db, PROV, _reading(("a", "operational")), None, T0 + timedelta(minutes=5), GAP)
    apply_reading(db, PROV, _reading(("a", "major_outage")), None, T0 + timedelta(minutes=10), GAP)
    apply_reading(db, PROV, _reading(("a", "operational")), None, T0 + timedelta(minutes=15), GAP)
    db.commit()
    comp, periods = _periods(db)
    assert [p[0] for p in periods] == ["operational", "major_outage", "operational"]
    assert periods[1][1:] == (T0 + timedelta(minutes=10), T0 + timedelta(minutes=15))
    assert comp.status == "operational" and comp.status_since == T0 + timedelta(minutes=15)


def test_silence_becomes_unknown_and_failed_page_is_unknown(db):
    apply_reading(db, PROV, _reading(("a", "operational")), None, T0, GAP)
    apply_reading(db, PROV, _reading(("a", "operational")), None, T0 + timedelta(hours=2), GAP)
    apply_reading(db, PROV, None, "HTTP 503", T0 + timedelta(hours=2, minutes=5), GAP)
    db.commit()
    comp, periods = _periods(db)
    assert [p[0] for p in periods] == ["operational", "unknown", "operational", "unknown"]
    assert periods[0][2] == T0 + timedelta(minutes=5)  # last check + one interval
    assert comp.status == "unknown"


def test_components_no_longer_listed_are_retired_unless_reading_incomplete(db):
    apply_reading(db, PROV, _reading(("a", "operational"), ("b", "operational")), None, T0, GAP)
    partial = _reading(("a", "operational"))
    partial.complete = False
    apply_reading(db, PROV, partial, None, T0 + timedelta(minutes=5), GAP)
    assert _periods(db, "b")[0].status == "unknown"
    apply_reading(db, PROV, _reading(("a", "operational")), None, T0 + timedelta(minutes=10), GAP)
    db.commit()
    b, periods = _periods(db, "b")
    assert b.retired and all(p[2] is not None for p in periods)


def test_uptime_ignores_unknown_and_counts_degraded_as_up():
    assert uptime({"operational": 3000, "degraded": 600, "major_outage": 400, "unknown": 5000}) == 90.0
    assert uptime({"unknown": 100}) is None
    tz = ZoneInfo("Europe/Zurich")
    p = [
        ServiceStatusPeriod(status="operational", started_at=T0, ended_at=T0 + timedelta(hours=23)),
        ServiceStatusPeriod(
            status="partial_outage", started_at=T0 + timedelta(hours=23), ended_at=T0 + timedelta(hours=24)
        ),
        ServiceStatusPeriod(status="operational", started_at=T0 + timedelta(hours=24), ended_at=None),
    ]
    windows, bars = component_history(p, T0 + timedelta(hours=48), tz, days=3)
    assert windows["24h"] == 100.0
    assert windows["7d"] == round(100 * 47 / 48, 3)
    # 2026-12-01 23:00 UTC = 2026-12-02 00:00 in Zurich: the outage hour falls on 2 December local time.
    assert [b["date"] for b in bars] == ["2026-12-01", "2026-12-02", "2026-12-03"]
    assert bars[1]["worst"] == "partial_outage" and bars[1]["down_minutes"] == 60
    assert bars[0]["worst"] == "operational"


# --- the whole check, with the real samples served by a fake transport ------------------------------
ROUTES = {
    "https://status.ninjaone.com/api/v2/summary.json": "ninjaone_summary.json",
    "https://status.huntress.com/api/v2/summary.json": "huntress_summary.json",
    "https://status.bitwarden.com/": "bitwarden.html",
    "https://status.bitwarden.com/state_feed/feed": "bitwarden_feed.atom",
    "https://status.cloud.microsoft/api/posts/mac": "ms_mac.json",
    "https://status.cloud.microsoft/api/posts/azure": "ms_azure.json",
    "https://status.cloud.microsoft/api/posts/ppac": "ms_ppac.json",
    "https://status.cloud.microsoft/api/posts/m365Consumer": "ms_m365consumer.json",
    "https://status.dev.azure.com/_apis/status/health": "azure_devops_health.json",
    "https://status.tungstencloud.com/proxy/status.tungstencloud.com": "tungsten_widget.json",
    "https://status.tungstencloud.com/europe/history.rss": "tungsten_europe_history.rss",
}


def _fetcher(broken: set[str] = frozenset()):
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url in broken or url not in ROUTES:
            return httpx.Response(404)
        return httpx.Response(200, content=(FIX / ROUTES[url]).read_bytes())

    return lambda: Fetcher(transport=httpx.MockTransport(handler), min_interval=0, max_attempts=1)


def test_check_all_and_api(client):
    assert check_all(timedelta(minutes=5), _fetcher({"https://status.huntress.com/api/v2/summary.json"}))
    data = client.get("/api/service-status").json()
    provs = {p["key"]: p for p in data["providers"]}
    assert list(provs) == ["microsoft", "ninjaone", "huntress", "printix", "bitwarden"]
    assert provs["printix"]["status"] == "operational"
    assert [c["name"] for c in provs["printix"]["components"]] == ["Printix"]
    assert provs["printix"]["incidents"][0]["title"] == "Printix printing failures"
    assert provs["ninjaone"]["incidents"][0]["title"] == "Email Delivery Issues"
    assert provs["huntress"]["error"] and provs["huntress"]["components"] == []
    ms = {c["name"]: c for c in provs["microsoft"]["components"]}
    assert {"Microsoft 365 (business services)", "Azure", "Azure DevOps", "Outlook.com"} <= set(ms)
    comp = ms["Azure"]
    assert comp["status"] == "operational" and len(comp["days"]) == 90
    assert comp["uptime"]["24h"] in (None, 100.0)  # measured for a few milliseconds so far


def test_check_endpoint_needs_portal_header(client):
    from tests.conftest import NO_PORTAL_HEADER

    assert client.post("/api/service-status/check", headers=NO_PORTAL_HEADER).status_code == 403


def test_outage_shows_in_attention_and_badge(client, db):
    now = datetime.now(UTC)
    ninja = S.Provider("ninjaone", "NinjaOne", "https://status.ninjaone.com", lambda f: S.Reading([]))
    apply_reading(db, ninja, _reading(("eu", "major_outage"), ("us", "degraded")), None, now, GAP)
    db.commit()
    data = client.get("/api/dashboard/attention").json()
    assert data["badges"]["services"] == 1
    item = next(i for i in data["items"] if i["key"] == "services")
    assert item["level"] == "critical" and item["href"] == "/service-status"
    assert item["title"] == "1 service has an outage" and "NinjaOne EU" in item["detail"]


def test_worker_schedules_the_check_when_enabled(settings):
    from apscheduler.schedulers.background import BackgroundScheduler

    from app.worker.jobs import register_jobs

    for enabled in (True, False):
        sched = BackgroundScheduler(timezone="Europe/Zurich")
        register_jobs(
            sched, settings.model_copy(update={"service_status_enabled": enabled, "service_status_minutes": 7})
        )
        job = sched.get_job("service_status")
        assert (job is not None) is enabled
        if job:
            assert job.args == (7,) and job.trigger.interval == timedelta(minutes=7)
