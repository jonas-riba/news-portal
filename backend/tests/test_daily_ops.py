"""Daily operations: duplicate cyberattacks, owner/ticket per CVE, the priority view, the outside
health endpoint and the related "needs attention" items."""

from datetime import timedelta

from sqlalchemy import select

from app.config import get_settings
from app.incidents.dedupe import link_duplicates, org_key
from app.models import (
    CollectionRun,
    Incident,
    Source,
    VulnerabilityAssignment,
    VulnerabilityHistory,
    WorkerHeartbeat,
)
from app.models.base import utcnow
from app.services.attention import attention

from .test_insights import _matched


def _source(db, key):
    src = db.scalar(select(Source).where(Source.key == key))
    if src is None:
        src = Source(key=key, name=key.upper(), kind="rss", section="incidents", url=f"https://example.com/{key}")
        db.add(src)
        db.flush()
    return src


def _report(db, source, n, org, verification="reported", days_ago=1, country=None):
    inc = Incident(
        source_id=_source(db, source).id,
        external_id=f"{source}-{n}",
        kind="attack",
        verification=verification,
        organisation=org,
        title=f"{org} attacked",
        url=f"https://example.com/{source}/{n}",
        country=country,
        disclosed_at=utcnow() - timedelta(days=days_ago),
    )
    db.add(inc)
    db.commit()
    return inc


def test_org_key_normalises_names():
    assert org_key("Nestlé S.A.") == org_key("NESTLE") == "nestle"
    assert org_key("lbb-treuhand.de") == org_key("LBB Treuhand GmbH") == "lbbtreuhand"
    assert org_key("www.example.ch") == "example"
    assert org_key("Muster AG") == org_key("Muster Holding AG")
    for placeholder in (None, "", "censored", "Unknown", "n/a", "-", "AG"):
        assert org_key(placeholder) is None


def test_duplicates_are_linked_across_sources_only(db):
    claim = _report(db, "leak", 1, "Muster AG", verification="claimed", days_ago=3)
    news = _report(db, "news", 1, "Muster", verification="reported", days_ago=1, country="CH")
    other = _report(db, "news", 2, "Other Corp", days_ago=1)
    # the same source twice is not a cross-source duplicate
    _report(db, "leak", 2, "Solo GmbH", verification="claimed", days_ago=2)
    _report(db, "leak", 3, "Solo", verification="claimed", days_ago=1)
    # same name but far apart in time: a different incident
    old = _report(db, "news", 3, "Muster AG", days_ago=30)

    stats = link_duplicates(db)
    db.commit()
    for x in (claim, news, other, old):
        db.refresh(x)
    assert stats["updated"] == 1
    assert news.duplicate_of_id is None  # reported beats claimed
    assert claim.duplicate_of_id == news.id
    assert other.duplicate_of_id is None and old.duplicate_of_id is None
    assert db.scalar(select(Incident).where(Incident.external_id == "leak-3")).duplicate_of_id is None

    # recomputed: once the reports no longer match, the link goes away
    claim.organisation = "Someone Else"
    db.commit()
    link_duplicates(db)
    db.commit()
    db.refresh(claim)
    assert claim.duplicate_of_id is None


def test_main_report_takes_missing_fields_from_duplicates(db):
    news = _report(db, "news", 1, "Muster", verification="verified", days_ago=2)
    leak = _report(db, "leak", 1, "Muster AG", verification="claimed", days_ago=3, country="CH")
    leak.threat_actor = "akira"
    db.commit()
    link_duplicates(db)
    db.commit()
    db.refresh(news)
    assert news.country == "CH" and news.threat_actor == "akira"


def test_incident_list_shows_duplicates_under_the_main_report(client, db):
    _report(db, "leak", 1, "Muster AG", verification="claimed", days_ago=3)
    _report(db, "news", 1, "Muster", days_ago=1)
    link_duplicates(db)
    db.commit()
    page = client.get("/api/incidents").json()
    assert page["total"] == 1
    (item,) = page["items"]
    assert [a["source_name"] for a in item["also_reported"]] == ["LEAK"]
    assert item["also_reported"][0]["verification"] == "claimed"
    csv = client.get("/api/incidents/export.csv").text
    assert "Also reported by" in csv.splitlines()[0] and "LEAK" in csv


def test_assignment_set_list_filter_and_remove(client, db):
    _matched(db)
    h: dict[str, str] = {}
    r = client.put(
        "/api/vulnerabilities/CVE-2026-2000/assignment",
        headers=h,
        json={"owner": "  Anna   Muster ", "ticket": "INC-42"},
    )
    assert r.status_code == 200
    assert r.json()["assignment"]["owner"] == "Anna Muster"
    assert r.json()["assignment"]["ticket"] == "INC-42"

    item = client.get("/api/vulnerabilities", params={"focus": "all"}).json()["items"][0]
    assert item["assignment"]["owner"] == "Anna Muster"
    assert client.get("/api/vulnerabilities/owners").json() == ["Anna Muster"]
    assert client.get("/api/vulnerabilities", params={"owner": "anna muster"}).json()["total"] == 1
    csv = client.get("/api/vulnerabilities/export.csv").text.splitlines()
    assert "Owner" in csv[0] and "Ticket" in csv[0] and "INC-42" in csv[1]

    # bulk: owner only, the ticket stays
    assert client.post(
        "/api/vulnerabilities/assignment", headers=h, json={"cve_ids": ["CVE-2026-2000"], "owner": "admin"}
    ).json() == {"updated": 1}
    assert client.get("/api/vulnerabilities", params={"owner": "Admin"}).json()["total"] == 1
    row = db.scalar(select(VulnerabilityAssignment))
    db.refresh(row)
    assert (row.owner, row.ticket) == ("admin", "INC-42")

    # both empty → the row is removed; every change is in the history
    client.put("/api/vulnerabilities/CVE-2026-2000/assignment", headers=h, json={"owner": "", "ticket": ""})
    db.expire_all()
    assert db.scalar(select(VulnerabilityAssignment)) is None
    hist = db.scalars(select(VulnerabilityHistory).where(VulnerabilityHistory.source == "assignment")).all()
    assert len(hist) == 3
    assert (
        client.put("/api/vulnerabilities/CVE-1999-0001/assignment", headers=h, json={"owner": "x"}).status_code == 404
    )


def test_priority_focus_limits_the_list(client, db):
    v = _matched(db)
    v.severity, v.exploited, v.is_kev, v.epss_score = "medium", False, False, 0.01
    db.commit()
    assert client.get("/api/vulnerabilities", params={"focus": "priority"}).json()["total"] == 0
    assert client.get("/api/vulnerabilities", params={"focus": "all"}).json()["total"] == 1
    v.epss_score = 0.5
    db.commit()
    assert client.get("/api/vulnerabilities", params={"focus": "priority"}).json()["total"] == 1
    assert client.get("/api/vulnerabilities", params={"focus": "bogus"}).status_code == 422


def test_collection_health_endpoint(client, db):
    r = client.get("/api/health/collection")
    assert r.status_code == 503 and any("worker offline" in p for p in r.json()["problems"])

    db.add(
        WorkerHeartbeat(
            worker_id="w1", hostname="h", version="1", started_at=utcnow(), last_seen_at=utcnow(), is_leader=True
        )
    )
    db.commit()
    r = client.get("/api/health/collection")
    assert r.status_code == 200 and r.json()["status"] == "ok"  # no run yet is not a problem

    db.add(CollectionRun(trigger="catch-up", status="running", started_at=utcnow()))
    db.commit()
    assert client.get("/api/health/collection").status_code == 200  # nor is a first run still busy

    db.add(CollectionRun(trigger="scheduled", status="failed", started_at=utcnow(), finished_at=utcnow()))
    db.commit()
    r = client.get("/api/health/collection").json()
    assert r["problems"] == ["no successful run yet"]

    old = utcnow() - timedelta(days=3)
    db.add(CollectionRun(trigger="scheduled", status="succeeded", started_at=old, finished_at=old))
    db.commit()
    r = client.get("/api/health/collection")
    assert r.status_code == 503 and r.json()["hours_since_success"] > 70

    db.add(CollectionRun(trigger="scheduled", status="partial", started_at=utcnow(), finished_at=utcnow()))
    db.commit()
    assert client.get("/api/health/collection").status_code == 200


def test_attention_mine_versions_and_tenant_flag(db):
    settings = get_settings()
    _matched(db)  # a potential match on a product without deployed versions
    a = attention(db, settings, me="admin")
    assert a["tenant_configured"] is False
    versions = next(i for i in a["items"] if i["key"] == "versions")
    assert versions["count"] == 1 and versions["href"] == "/products"
    assert not any(i["key"] == "mine" for i in a["items"])

    v = db.scalar(select(VulnerabilityAssignment.vulnerability_id))
    assert v is None
    from app.models import Vulnerability

    vuln = db.scalar(select(Vulnerability))
    db.add(VulnerabilityAssignment(vulnerability_id=vuln.id, owner="Admin", ticket=""))
    db.commit()
    mine = next(i for i in attention(db, settings, me=" admin ")["items"] if i["key"] == "mine")
    assert mine["count"] == 1 and "mine=true" in mine["href"]
    # without a name set in this browser there is no "assigned to you"
    assert not any(i["key"] == "mine" for i in attention(db, settings)["items"])
    # the API passes the name through
    from fastapi.testclient import TestClient

    from app.main import create_app

    with TestClient(create_app()) as c:
        items = c.get("/api/dashboard/attention", params={"me": "Admin"}).json()["items"]
        assert any(i["key"] == "mine" for i in items)
