"""Microsoft 365 tenant integration (Graph / Defender, mocked) and Sign in with Microsoft (Entra ID)."""

from datetime import timedelta
from urllib.parse import parse_qs

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from app.collectors.http import Fetcher, FetchError
from app.config import get_settings
from app.integrations import tenant
from app.integrations.microsoft import MicrosoftClient, NotConfigured
from app.models import TenantItem, VulnerabilityMatch
from app.models.base import utcnow
from app.notify.digest import build_digest
from app.vulns.matching import rematch

from .test_vulns import MSRC_VULN, _product, _vuln

TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _settings(**kw):
    base = {
        "ms_tenant_id": TENANT,
        "ms_client_id": CLIENT,
        "ms_client_secret": SecretStr("client-secret-value"),
    }
    return get_settings().model_copy(update={**base, **kw})


def _token_transport(calls=None):
    def handler(req: httpx.Request):
        if calls is not None:
            calls.append(parse_qs(req.content.decode()))
        return httpx.Response(200, json={"access_token": "tok-123", "expires_in": 3600})

    return httpx.MockTransport(handler)


def _client(routes: dict[str, object]):
    """Graph/Defender mock: path → JSON (or callable(request) → Response)."""

    def handler(req: httpx.Request):
        assert req.headers["authorization"] == "Bearer tok-123"
        target = routes.get(req.url.path)
        if callable(target):
            return target(req)
        if target is None:
            return httpx.Response(404, json={})
        return httpx.Response(200, json=target)

    f = Fetcher(transport=httpx.MockTransport(handler), min_interval=0, sleep=lambda s: None, max_attempts=1)
    return MicrosoftClient(_settings(), f, token_transport=_token_transport())


ISSUES = {
    "value": [
        {
            "id": "EX100",
            "title": "Users can't join meetings",
            "service": "Microsoft Teams",
            "classification": "incident",
            "status": "serviceDegradation",
            "isResolved": False,
            "impactDescription": "Users may be unable to join Teams meetings.",
            "startDateTime": "2026-12-09T08:00:00Z",
            "lastModifiedDateTime": "2026-12-09T09:00:00Z",
            "posts": [{"createdDateTime": "2026-12-09T09:00:00Z", "description": {"content": "<p>Investigating</p>"}}],
        },
        {
            "id": "EX099",
            "title": "Old advisory",
            "service": "Exchange Online",
            "classification": "advisory",
            "status": "serviceRestored",
            "isResolved": True,
        },
    ]
}
MESSAGES = {
    "value": [
        {
            "id": "MC900001",
            "title": "Retirement of the legacy Teams client",
            "services": ["Microsoft Teams"],
            "category": "planForChange",
            "severity": "high",
            "isMajorChange": True,
            "actionRequiredByDateTime": "2027-01-15T00:00:00Z",
            "lastModifiedDateTime": "2026-12-08T00:00:00Z",
            "body": {"content": "<p>Move users to the new client.</p>"},
            "tags": ["Admin impact"],
        }
    ],
    "@odata.nextLink": "https://graph.microsoft.com/v1.0/admin/serviceAnnouncement/messages?$skiptoken=2",
}
MESSAGES_2 = {"value": [{"id": "MC900002", "title": "Stay informed", "services": ["SharePoint Online"]}]}


def _messages(req):
    return httpx.Response(200, json=MESSAGES_2 if "skiptoken" in str(req.url) else MESSAGES)


def test_client_requires_configuration_and_reports_permission_problems():
    with pytest.raises(NotConfigured):
        MicrosoftClient(get_settings(), Fetcher())
    c = _client({"/v1.0/admin/serviceAnnouncement/issues": lambda r: httpx.Response(403, json={})})
    with pytest.raises(FetchError, match="ServiceHealth.Read.All"):
        c.graph("/admin/serviceAnnouncement/issues")
    evil = {"value": [], "@odata.nextLink": "https://evil.example/steal"}
    c = _client({"/v1.0/admin/serviceAnnouncement/issues": evil})
    with pytest.raises(FetchError, match="another host"):
        c.graph("/admin/serviceAnnouncement/issues")


def test_token_request_uses_client_credentials():
    calls = []
    c = MicrosoftClient(_settings(), Fetcher(), token_transport=_token_transport(calls))
    assert c.token("https://graph.microsoft.com/.default") == "tok-123"
    c.token("https://graph.microsoft.com/.default")  # cached
    assert len(calls) == 1
    assert calls[0]["grant_type"] == ["client_credentials"] and calls[0]["client_id"] == [CLIENT]

    def refuse(req):
        return httpx.Response(401, json={"error": "invalid_client", "error_description": "AADSTS7000215: bad secret"})

    c = MicrosoftClient(_settings(), Fetcher(), token_transport=httpx.MockTransport(refuse))
    with pytest.raises(FetchError, match="AADSTS7000215") as e:
        c.token("x")
    assert "client-secret-value" not in str(e.value)


def test_service_announcements_sync_and_api(client, db):
    c = _client(
        {"/v1.0/admin/serviceAnnouncement/issues": ISSUES, "/v1.0/admin/serviceAnnouncement/messages": _messages}
    )
    stats = tenant.sync_service_announcements(db, c, issues=True, messages=True)
    db.commit()
    assert stats == {"seen": 4, "new": 4, "updated": 0}
    again = tenant.sync_service_announcements(db, c, issues=True, messages=True)
    assert again["new"] == 0 and again["updated"] == 0
    mc = db.scalar(select(TenantItem).where(TenantItem.external_id == "MC900001"))
    assert mc.is_major_change and mc.action_required_by.year == 2027 and "new client" in mc.body_text
    r = client.get("/api/tenant/items", params={"kind": "issue", "active": True}).json()
    assert r["total"] == 1 and r["items"][0]["external_id"] == "EX100"
    r = client.get("/api/tenant/items", params={"kind": "message", "major": True}).json()
    assert [i["external_id"] for i in r["items"]] == ["MC900001"]
    assert client.get(f"/api/tenant/items/{mc.id}").json()["body_text"].startswith("Move users")
    facets = client.get("/api/tenant/facets", params={"kind": "message"}).json()
    assert {f["key"] for f in facets["services"]} == {"Microsoft Teams", "SharePoint Online"}


def test_digest_reports_new_tenant_items(db):
    c = _client(
        {"/v1.0/admin/serviceAnnouncement/issues": ISSUES, "/v1.0/admin/serviceAnnouncement/messages": _messages}
    )
    tenant.sync_service_announcements(db, c, issues=True, messages=True)
    db.commit()
    now = utcnow()
    d = build_digest(db, now - timedelta(hours=1), now + timedelta(seconds=1), {"news": False, "incidents": "off"})
    ids = [t["external_id"] for t in d.tenant]
    assert ids == ["EX100", "MC900001"]  # resolved advisory and plain "stay informed" post are not reported
    assert "2 tenant notices" in d.headline()


def test_intune_versions_fill_products_and_confirm_matches(db):
    _vuln(db, cve="CVE-2026-1000", nvd=None, msrc=MSRC_VULN)  # fixed in 10.0.26100.9911
    win = _product(
        db,
        name="Windows 11",
        vendor="Microsoft",
        msrc_product_patterns=["Windows 11 Version 24H2*"],
        version_source="intune",
        intune_patterns=["os:Windows"],
    )
    devices = {
        "value": [
            {"operatingSystem": "Windows", "osVersion": "10.0.26100.4652"},
            {"operatingSystem": "Windows", "osVersion": "10.0.26100.4652"},
            {"operatingSystem": "Windows", "osVersion": "10.0.26100.9911"},
            {"operatingSystem": "Windows", "osVersion": "10.0.19045.6000"},  # Windows 10: other release line
            {"operatingSystem": "iOS", "osVersion": "18.1"},
        ]
    }
    c = _client({"/v1.0/deviceManagement/managedDevices": devices})
    stats = tenant.sync_intune_versions(db, c)
    db.commit()
    db.refresh(win)
    assert stats["products"] == 1 and stats["updated"] == 1
    assert win.deployed_versions == ["10.0.26100.9911", "10.0.26100.4652"]
    assert win.version_devices == {"10.0.26100.4652": 2, "10.0.26100.9911": 1}
    rematch(db)
    m = db.scalar(select(VulnerabilityMatch).where(VulnerabilityMatch.product_id == win.id))
    assert m.confidence == "confirmed" and m.matched_versions == ["10.0.26100.4652"]


def test_intune_detected_apps_by_name_pattern(db):
    chrome = _product(
        db, cpe_patterns=["cpe:2.3:a:google:chrome"], version_source="intune", intune_patterns=["Google Chrome*"]
    )
    apps = {
        "value": [
            {"displayName": "Google Chrome", "version": "131.0.6778.86", "deviceCount": 40},
            {"displayName": "Google Chrome Beta", "version": "132.0.1", "deviceCount": 2},
            {"displayName": "Mozilla Firefox", "version": "133.0", "deviceCount": 9},
        ]
    }
    tenant.sync_intune_versions(db, _client({"/v1.0/deviceManagement/detectedApps": apps}))
    db.commit()
    db.refresh(chrome)
    assert chrome.deployed_versions == ["132.0.1", "131.0.6778.86"]
    assert chrome.version_devices["131.0.6778.86"] == 40


def test_defender_exposure_confirms_and_creates_matches(client, db):
    v = _vuln(db)  # Chrome CVE-2026-2000
    chrome = _product(db, cpe_patterns=["cpe:2.3:a:google:chrome"])
    other = _product(db, name="Contoso App", vendor="Contoso")  # no structured identifier at all
    rows = {
        "value": [
            {"cveId": "CVE-2026-2000", "machineId": "m1", "productName": "chrome", "productVersion": "131.0.1"},
            {"cveId": "CVE-2026-2000", "machineId": "m2", "productName": "chrome", "productVersion": "131.0.2"},
            {"cveId": "CVE-2026-2000", "machineId": "m2", "productName": "contoso_app", "fixingKbId": "5070000"},
            {"cveId": "not-a-cve", "machineId": "m3"},
        ]
    }
    c = _client({"/api/vulnerabilities/machinesVulnerabilities": rows})
    stats = tenant.sync_defender(db, c)
    db.commit()
    assert stats == {"seen": 4, "cves": 1, "devices": 2}
    rematch(db)
    db.commit()
    by_product = {m.product_id: m for m in db.scalars(select(VulnerabilityMatch)).all()}
    assert by_product[chrome.id].confidence == "confirmed"
    assert "2 exposed devices" in by_product[chrome.id].reasons[0]
    assert by_product[other.id].confidence == "confirmed"  # Defender found it where identifiers did not
    item = client.get("/api/vulnerabilities", params={"exposed": True}).json()["items"][0]
    assert item["cve_id"] == v.cve_id and item["devices_exposed"] == 2
    detail = client.get(f"/api/vulnerabilities/{v.cve_id}").json()
    assert detail["defender"]["fixing_kbs"] == ["KB5070000"]


def test_tenant_status_switches_and_test_endpoint(client):
    h: dict[str, str] = {}
    st = client.get("/api/tenant/status").json()
    assert st["configured"] is False and st["switches"]["defender"] is False
    r = client.put("/api/tenant/switches", headers=h, json={"defender": True})
    assert r.json()["defender"] is True
    assert client.post("/api/tenant/test", headers=h).status_code == 409
