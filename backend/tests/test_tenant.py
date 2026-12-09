"""Microsoft 365 tenant integration (Graph / Defender, mocked) and Sign in with Microsoft (Entra ID)."""

import json
import time
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import select

from app.collectors.http import Fetcher, FetchError
from app.config import get_settings
from app.integrations import tenant
from app.integrations.microsoft import MicrosoftClient, NotConfigured
from app.models import Product, TenantItem, User, VulnerabilityMatch
from app.models.base import utcnow
from app.notify.digest import build_digest
from app.services import entra
from app.vulns.matching import rematch

from .conftest import ADMIN_PASSWORD, login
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

    login(client)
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
    login(client)
    item = client.get("/api/vulnerabilities", params={"exposed": True}).json()["items"][0]
    assert item["cve_id"] == v.cve_id and item["devices_exposed"] == 2
    detail = client.get(f"/api/vulnerabilities/{v.cve_id}").json()
    assert detail["defender"]["fixing_kbs"] == ["KB5070000"]


def test_tenant_status_switches_and_test_endpoint(client):
    h = {"X-CSRF-Token": login(client)}
    st = client.get("/api/tenant/status").json()
    assert st["configured"] is False and st["switches"]["defender"] is False
    r = client.put("/api/tenant/switches", headers=h, json={"defender": True})
    assert r.json()["defender"] is True
    assert client.post("/api/tenant/test", headers=h).status_code == 409


# --- Sign in with Microsoft ----------------------------------------------------------------------------

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _id_token(nonce: str, **claims):
    now = int(time.time())
    body = {
        "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
        "aud": CLIENT,
        "sub": "subject",
        "oid": "00000000-0000-0000-0000-00000000beef",
        "tid": TENANT,
        "iat": now,
        "nbf": now,
        "exp": now + 3600,
        "nonce": nonce,
        "preferred_username": "jane@contoso.com",
        "name": "Jane Admin",
        "roles": ["Portal.Reader"],
        **claims,
    }
    return jwt.encode(body, KEY, algorithm="RS256")


def test_flow_cookie_is_signed_and_expires():
    s = _settings(entra_login=True)
    sealed = entra.seal(s, {"state": "x", "exp": time.time() + 60})
    assert entra.unseal(s, sealed)["state"] == "x"
    assert entra.unseal(s, sealed[:-2] + "AA") is None
    assert entra.unseal(s, entra.seal(s, {"state": "x", "exp": time.time() - 1})) is None


def test_id_token_validation():
    s = _settings(entra_login=True)
    pub = KEY.public_key()
    assert entra.validate_id_token(s, _id_token("n1"), "n1", key=pub)["oid"].endswith("beef")
    for bad in (
        _id_token("n1", aud="someone-else"),
        _id_token("n1", iss="https://login.microsoftonline.com/99999999-2222-3333-4444-555555555555/v2.0"),
        _id_token("n1", exp=int(time.time()) - 3600),
        _id_token("other-nonce"),
    ):
        with pytest.raises(entra.EntraError):
            entra.validate_id_token(s, bad, "n1", key=pub)
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(entra.EntraError):
        entra.validate_id_token(s, _id_token("n1"), "n1", key=other_key.public_key())


def _entra_app(monkeypatch, s):
    from app.main import create_app

    app = create_app(s)
    app.dependency_overrides[get_settings] = lambda: s

    class Keys:
        def get_signing_key_from_jwt(self, token):
            return type("K", (), {"key": KEY.public_key()})()

    monkeypatch.setattr(entra, "_jwks", lambda settings: Keys())
    return app


def test_sign_in_with_microsoft_end_to_end_as_reader(db, monkeypatch):
    s = _settings(entra_login=True)
    app = _entra_app(monkeypatch, s)
    with TestClient(app, base_url="http://testserver") as c:
        assert c.get("/api/auth/providers").json() == {"local": True, "entra": True}
        r = c.get("/api/auth/entra/start", params={"next": "/security"}, follow_redirects=False)
        assert r.status_code == 303
        q = parse_qs(urlsplit(r.headers["location"]).query)
        assert q["code_challenge_method"] == ["S256"] and q["client_id"] == [CLIENT]
        assert q["redirect_uri"] == ["http://testserver/api/auth/entra/callback"]
        nonce = q["nonce"][0]
        monkeypatch.setattr(entra, "redeem_code", lambda settings, code, verifier, uri: _id_token(nonce))

        # wrong state → back to the login page, no session
        r = c.get("/api/auth/entra/callback", params={"code": "c", "state": "forged"}, follow_redirects=False)
        assert r.headers["location"].startswith("/login?error=")

        r = c.get("/api/auth/entra/start", params={"next": "/security"}, follow_redirects=False)
        q = parse_qs(urlsplit(r.headers["location"]).query)
        nonce = q["nonce"][0]
        r = c.get("/api/auth/entra/callback", params={"code": "c", "state": q["state"][0]}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/security"
        me = c.get("/api/auth/me").json()
        assert me["user"]["role"] == "viewer" and me["user"]["auth_provider"] == "entra"
        assert me["user"]["display_name"] == "Jane Admin"
        h = {"X-CSRF-Token": me["csrf_token"]}
        # read-only: no collection runs, no product changes — but own news state is fine
        assert c.post("/api/collection/runs", headers=h).status_code == 403
        assert c.put("/api/sla", headers=h, json={}).status_code == 403
        assert c.post("/api/news/mark-read", headers=h, json={}).status_code == 200
        assert (
            c.post("/api/auth/password", headers=h, json={"current_password": "x", "new_password": "y"}).status_code
            == 400
        )
    user = db.scalar(select(User).where(User.external_id.is_not(None)))
    assert user.username == "jane@contoso.com" and user.password_hash == entra.UNUSABLE_PASSWORD


def test_sign_in_without_app_role_or_clashing_local_name_is_refused(db, monkeypatch):
    s = _settings(entra_login=True)
    app = _entra_app(monkeypatch, s)
    with TestClient(app, base_url="http://testserver") as c:
        for claims, expected in (({"roles": []}, "no access"), ({"preferred_username": "admin"}, "local account")):
            r = c.get("/api/auth/entra/start", follow_redirects=False)
            q = parse_qs(urlsplit(r.headers["location"]).query)
            token = _id_token(q["nonce"][0], **claims)
            monkeypatch.setattr(entra, "redeem_code", lambda settings, code, verifier, uri, t=token: t)
            r = c.get("/api/auth/entra/callback", params={"code": "c", "state": q["state"][0]}, follow_redirects=False)
            assert expected in parse_qs(urlsplit(r.headers["location"]).query)["error"][0]
            assert c.get("/api/auth/me").status_code == 401
    # local password login still works (break-glass)
    with TestClient(app, base_url="http://testserver") as c:
        assert c.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}).status_code == 200


def test_entra_routes_are_off_by_default(client):
    assert client.get("/api/auth/providers").json() == {"local": True, "entra": False}
    assert client.get("/api/auth/entra/start", follow_redirects=False).status_code == 404


def test_admin_role_from_app_role(db):
    s = _settings(entra_login=True)
    claims = json.loads(json.dumps({"oid": "x-1", "preferred_username": "boss@contoso.com", "roles": ["Portal.Admin"]}))
    u = entra.upsert_user(db, s, claims)
    assert u.role == "admin" and u.auth_provider == "entra"
    assert db.scalar(select(Product.id)) is None  # unrelated tables untouched
