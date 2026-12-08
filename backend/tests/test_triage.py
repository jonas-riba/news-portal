"""Triage of matched vulnerabilities: decisions, filters, history, automatic reopening, dashboard."""

from sqlalchemy import select

from app.models import VulnerabilityHistory, VulnerabilityTriage
from app.models.base import utcnow
from app.vulns.matching import rematch
from app.vulns.store import upsert_view
from app.vulns.triage import reopen_on_escalation, set_triage

from .conftest import login
from .test_vulns import _product, _vuln


def _setup(db):
    v = _vuln(db)  # CVE-2026-2000, Chrome, not exploited
    _product(db, cpe_patterns=["cpe:2.3:a:google:chrome"])
    rematch(db)
    db.commit()
    return v


def test_triage_api_filters_and_history(client, db):
    v = _setup(db)
    h = {"X-CSRF-Token": login(client)}
    r = client.put(
        f"/api/vulnerabilities/{v.cve_id}/triage", headers=h, json={"status": "patched", "note": "KB rolled out"}
    )
    assert r.status_code == 200 and r.json()["triage"]["status"] == "patched"
    assert r.json()["triage"]["updated_by"] == "admin"

    assert client.get("/api/vulnerabilities", params={"triage": ["open", "in_progress"]}).json()["total"] == 0
    assert client.get("/api/vulnerabilities", params={"triage": "patched"}).json()["total"] == 1
    assert client.get("/api/vulnerabilities").json()["items"][0]["triage"]["note"] == "KB rolled out"

    detail = client.get(f"/api/vulnerabilities/{v.cve_id}").json()
    assert detail["triage"]["status"] == "patched"
    assert any(e["source"] == "triage" for e in detail["history"])

    r = client.put(f"/api/vulnerabilities/{v.cve_id}/triage", headers=h, json={"status": "open"})
    assert r.json()["triage"] is None
    assert client.get("/api/vulnerabilities", params={"triage": "open"}).json()["total"] == 1
    # no CSRF token → rejected
    assert client.put(f"/api/vulnerabilities/{v.cve_id}/triage", json={"status": "patched"}).status_code == 403
    assert client.put(f"/api/vulnerabilities/{v.cve_id}/triage", headers=h, json={"status": "bogus"}).status_code == 422


def test_bulk_triage(client, db):
    _setup(db)
    _vuln(db, cve="CVE-2026-2001")
    rematch(db)
    db.commit()
    h = {"X-CSRF-Token": login(client)}
    body = {"cve_ids": ["CVE-2026-2000", "cve-2026-2001"], "status": "not_affected", "note": "feature not used"}
    assert client.post("/api/vulnerabilities/triage", headers=h, json=body).json() == {"updated": 2}
    assert client.get("/api/vulnerabilities", params={"triage": "not_affected"}).json()["total"] == 2
    bad = {**body, "cve_ids": ["CVE-1999-0001"]}
    assert client.post("/api/vulnerabilities/triage", headers=h, json=bad).status_code == 404


def test_risk_accepted_is_reopened_when_exploited(db):
    v = _setup(db)
    set_triage(db, v, "risk_accepted", "low exposure", None)
    db.commit()
    assert reopen_on_escalation(db) == {"reopened": 0}

    upsert_view(db, v.cve_id, "kev", {"name": "x", "date_added": utcnow().date().isoformat()})
    db.commit()
    assert reopen_on_escalation(db) == {"reopened": 1}
    db.commit()
    assert db.get(VulnerabilityTriage, v.id) is None
    last = db.scalars(
        select(VulnerabilityHistory)
        .where(VulnerabilityHistory.source == "triage")
        .order_by(VulnerabilityHistory.id.desc())
    ).first()
    assert last.changes["triage"] == {"old": "risk_accepted", "new": "open"}
    assert "exploited" in last.changes["reopened"]


def test_not_affected_stays_unless_a_new_product_matches(db):
    v = _setup(db)
    set_triage(db, v, "not_affected", "", None)
    db.commit()
    upsert_view(db, v.cve_id, "kev", {"name": "x", "date_added": utcnow().date().isoformat()})
    db.commit()
    assert reopen_on_escalation(db) == {"reopened": 0}  # exploitation does not change "not affected"

    _product(db, name="Chrome (kiosk)", cpe_patterns=["cpe:2.3:a:google:chrome"])
    rematch(db)
    db.commit()
    assert reopen_on_escalation(db) == {"reopened": 1}


def test_dashboard_ignores_decided_vulnerabilities(client, db):
    v = _setup(db)
    upsert_view(db, v.cve_id, "kev", {"name": "x", "date_added": utcnow().date().isoformat()})
    db.commit()
    h = {"X-CSRF-Token": login(client)}
    assert client.get("/api/dashboard").json()["vulnerabilities"]["exploited"] == 1
    client.put(f"/api/vulnerabilities/{v.cve_id}/triage", headers=h, json={"status": "patched"})
    d = client.get("/api/dashboard").json()["vulnerabilities"]
    assert d["exploited"] == 0 and d["latest_exploited"] == []
    client.put(f"/api/vulnerabilities/{v.cve_id}/triage", headers=h, json={"status": "in_progress"})
    d = client.get("/api/dashboard").json()["vulnerabilities"]
    assert d["exploited"] == 1 and d["in_progress"] == 1
