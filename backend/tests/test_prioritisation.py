"""EPSS scores, remediation due dates (SLA) and the Patch Tuesday view."""

import gzip
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select, update

from app.collectors.http import Fetcher, FetchError
from app.models import Vulnerability, VulnerabilityMatch
from app.models.base import utcnow
from app.notify.digest import build_digest
from app.vulns.derive import release_id
from app.vulns.epss import apply_scores, collect_epss, parse_epss
from app.vulns.matching import rematch
from app.vulns.sla import due_label, save_policy
from app.vulns.store import upsert_view
from app.vulns.triage import set_triage

from .conftest import login
from .test_vulns import MSRC_VULN, _product, _vuln

EPSS_CSV = (
    "#model_version:v2026.06.15,score_date:2026-12-08T12:00:19Z\n"
    "cve,epss,percentile\n"
    "CVE-2026-2000,0.41250,0.97100\n"
    "CVE-2026-9999,0.00100,0.10000\n"
    "CVE-BROKEN,x,y\n"
)


def test_release_id_from_document_or_publication_month():
    assert release_id({"release": "2026-Nov-B", "published": "2026-11-20T08:00:00"}) == "2026-Nov-B"
    assert release_id({"published": "2026-11-11T08:00:00"}) == "2026-Nov"
    assert release_id({}) is None


def test_parse_epss_plain_and_gzip():
    d, scores = parse_epss(EPSS_CSV.encode())
    assert d.isoformat() == "2026-12-08" and scores["CVE-2026-2000"] == (0.4125, 0.971)
    assert "CVE-BROKEN" not in scores
    assert parse_epss(gzip.compress(EPSS_CSV.encode()))[1] == scores
    with pytest.raises(FetchError):
        parse_epss(b"cve,score\nCVE-1,1\n")


def test_collect_epss_updates_known_cves_only(db):
    v = _vuln(db)
    fetcher = Fetcher(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, content=gzip.compress(EPSS_CSV.encode()))),
        min_interval=0,
        sleep=lambda s: None,
    )
    with fetcher:
        stats = collect_epss(db, fetcher)
    db.commit()
    db.refresh(v)
    assert stats == {"seen": 1, "scored": 1, "updated": 1}
    assert v.epss_score == 0.4125 and v.epss_percentile == 0.971 and v.epss_date.isoformat() == "2026-12-08"
    # same scores again → nothing to write
    assert apply_scores(db, None, {"CVE-2026-2000": (0.4125, 0.971)})["updated"] == 0


def _matched(db, days_ago: int, **kw):
    v = _vuln(db, **kw)
    _product(db, cpe_patterns=["cpe:2.3:a:google:chrome"])
    rematch(db)
    db.execute(update(VulnerabilityMatch).values(first_matched_at=utcnow() - timedelta(days=days_ago)))
    db.commit()
    return v


def test_due_dates_overdue_filter_dashboard_and_triage(client, db):
    _matched(db, days_ago=40)  # high (CVSS 8.8) → 30 days → overdue by ~10 days
    login(client)
    items = client.get("/api/vulnerabilities", params={"due": "overdue"}).json()
    assert items["total"] == 1
    due = items["items"][0]["due_date"]
    assert due < utcnow().date().isoformat()
    assert client.get("/api/vulnerabilities", params={"sort": "due"}).json()["total"] == 1
    assert client.get("/api/vulnerabilities/CVE-2026-2000").json()["due_date"] == due
    vu = client.get("/api/dashboard").json()["vulnerabilities"]
    assert vu["overdue"] == 1 and vu["due_7d"] == 0

    v = db.scalar(select(Vulnerability))
    set_triage(db, v, "patched", "", None)
    db.commit()
    assert client.get("/api/vulnerabilities", params={"due": "overdue"}).json()["total"] == 0
    assert client.get("/api/dashboard").json()["vulnerabilities"]["overdue"] == 0
    detail = client.get("/api/vulnerabilities/CVE-2026-2000").json()
    assert detail["due_date"] is None  # decided → no deadline


def test_due_soon_and_policy_api(client, db):
    _matched(db, days_ago=25)  # high → due in ~5 days
    h = {"X-CSRF-Token": login(client)}
    vu = client.get("/api/dashboard").json()["vulnerabilities"]
    assert vu["overdue"] == 0 and vu["due_7d"] == 1
    assert client.get("/api/vulnerabilities", params={"due": "week"}).json()["total"] == 1

    policy = client.get("/api/sla").json()
    assert policy["high"] == 30 and policy["enabled"] is True
    r = client.put("/api/sla", headers=h, json={**policy, "high": 20})
    assert r.status_code == 200
    assert client.get("/api/dashboard").json()["vulnerabilities"]["overdue"] == 1
    assert client.put("/api/sla", headers=h, json={**policy, "high": 0}).status_code == 422
    assert client.put("/api/sla", json={**policy, "high": 20}).status_code == 403  # CSRF
    client.put("/api/sla", headers=h, json={**policy, "enabled": False})
    vu = client.get("/api/dashboard").json()["vulnerabilities"]
    assert vu["overdue"] is None
    assert client.get("/api/vulnerabilities").json()["items"][0]["due_date"] is None


def test_cisa_due_date_applies_when_earlier(client, db):
    kev = {"name": "Chrome UAF", "date_added": "2026-11-01", "due_date": "2026-11-22"}
    _matched(db, days_ago=1, kev=kev)  # exploited → 7 days from yesterday, but CISA date is earlier
    login(client)
    assert client.get("/api/vulnerabilities").json()["items"][0]["due_date"] == "2026-11-22"
    save_policy(db, {"use_kev_due_date": False}, None)
    db.commit()
    assert client.get("/api/vulnerabilities").json()["items"][0]["due_date"] > "2026-11-22"


def test_digest_reports_cves_that_became_overdue(db):
    _matched(db, days_ago=31)  # due yesterday → overdue since today
    now = utcnow()
    d = build_digest(db, now - timedelta(days=1), now, {"vulnerabilities": True, "news": False, "incidents": "off"})
    assert [x["cve_id"] for x in d.overdue] == ["CVE-2026-2000"] and "1 overdue" in d.headline()
    # a later window does not repeat it
    d2 = build_digest(db, now, now + timedelta(hours=1), {"vulnerabilities": True, "news": False, "incidents": "off"})
    assert d2.overdue == []


def test_due_label():
    today = utcnow().date()
    assert due_label(today - timedelta(days=1), today) == "overdue by 1 day"
    assert due_label(today, today) == "due today"
    assert due_label(today + timedelta(days=3), today) == "due in 3 days"
    assert due_label(None, today) is None


def test_patch_tuesday_release_view(client, db):
    _vuln(db, cve="CVE-2026-1000", nvd=None, msrc=MSRC_VULN)
    _product(db, name="Windows 11", vendor="Microsoft", msrc_product_patterns=["Windows 11 Version 24H2*"])
    rematch(db)
    db.commit()
    login(client)
    releases = client.get("/api/patch-tuesday").json()
    assert releases[0]["release"] == "2026-Nov" and releases[0]["relevant"] == 1 and releases[0]["exploited"] == 1
    r = client.get("/api/patch-tuesday/2026-Nov").json()
    assert r["totals"]["cves"] == 1 and r["relevant"]["open"] == 1
    p = r["products"][0]
    assert p["product_name"] == "Windows 11" and p["kb_articles"] == ["KB5132043"]
    assert p["fixed_builds"] == ["10.0.26100.9911"] and p["exploited"] == 1
    assert r["vulnerabilities"][0]["cve_id"] == "CVE-2026-1000"
    assert client.get("/api/vulnerabilities", params={"release": "2026-Nov"}).json()["total"] == 1
    assert client.get("/api/patch-tuesday/1999-Jan").status_code == 404


def test_msrc_release_is_kept_from_document(db):
    from app.vulns.msrc import parse_vulnerability

    from .test_vulns import MSRC_NAMES

    view, aff = parse_vulnerability(MSRC_VULN, MSRC_NAMES)
    view["release"] = "2026-Dec"
    v = upsert_view(db, "CVE-2026-1000", "msrc", view, aff)
    db.commit()
    assert v.msrc_release == "2026-Dec"


def test_version_hints_from_msrc_and_nvd(client, db):
    _vuln(db, cve="CVE-2026-1000", nvd=None, msrc=MSRC_VULN)
    _vuln(db)  # NVD Chrome < 131.0.6778.108
    win = _product(db, name="Windows 11", vendor="Microsoft", msrc_product_patterns=["Windows 11 Version 24H2*"])
    chrome = _product(db, cpe_patterns=["cpe:2.3:a:google:chrome"], deployed_versions=["131.0.6778.86"])
    login(client)
    h = client.get(f"/api/products/{win.id}/version-hints").json()
    assert h["msrc"][0]["latest_fixed"] == "10.0.26100.9911" and h["msrc"][0]["line"] == "10.0.26100"
    assert h["msrc"][0]["kb_articles"] == ["KB5132043"] and h["msrc"][0]["release"] == "2026-Nov"
    assert h["nvd"] == []
    h = client.get(f"/api/products/{chrome.id}/version-hints").json()
    assert h["nvd"][0]["latest_fixed"] == "131.0.6778.108" and h["nvd"][0]["line"] == "131"
    assert h["deployed_by_line"] == {"131.0.6778": ["131.0.6778.86"]}
    assert client.get("/api/products/9999/version-hints").status_code == 404


def test_release_sort_key_handles_both_formats():
    from app.api.routes.patch_tuesday import release_sort_key

    keys = ["2026-Nov", "Dec-2026", "2026-Dec", "2025-Jan", "weird"]
    assert sorted(keys, key=release_sort_key, reverse=True)[:3] == ["Dec-2026", "2026-Dec", "2026-Nov"]
    assert release_sort_key("weird") == (0, 0, "weird")
