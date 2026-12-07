"""Vulnerability intelligence: parsing, merging, history, matching, collectors (mocked HTTP) and API."""

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import func, select

from app.collectors.http import Fetcher
from app.models import Product, Vulnerability, VulnerabilityHistory, VulnerabilityMatch
from app.models.base import utcnow
from app.vulns.cpe import matches_pattern, validate_pattern
from app.vulns.derive import derive
from app.vulns.kev import collect_kev
from app.vulns.matching import CompiledProduct, match_one, rematch
from app.vulns.msrc import _exploit_flags, collect_msrc, parse_vulnerability
from app.vulns.nvd import collect_nvd, parse_cve
from app.vulns.store import upsert_view
from app.vulns.versions import in_range, same_line

from .conftest import login

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)


# --- pure logic --------------------------------------------------------------------------------


def test_version_ranges():
    assert in_range("131.0.6778.86", end_excl="131.0.6778.108") is True
    assert in_range("131.0.6778.108", end_excl="131.0.6778.108") is False
    assert in_range("10.0.26100.4652", start_incl="10.0.26100.0", end_excl="10.0.26100.4946") is True
    assert in_range("2.0", exact="2.0") is True
    assert in_range("2.0") is None  # no bounds → cannot evaluate
    assert in_range("not-a-version", end_excl="1.0") is None


def test_fixed_build_applies_only_to_the_same_release_line():
    assert same_line("10.0.26100.4652", "10.0.26100.9911")
    assert not same_line("10.0.22631.5624", "10.0.26100.9911")  # Windows 11 23H2 vs 24H2 fix


def test_cpe_patterns():
    assert matches_pattern("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "cpe:2.3:a:google:chrome")
    assert not matches_pattern("cpe:2.3:a:google:chrome_os:*:*:*:*:*:*:*:*", "cpe:2.3:a:google:chrome")
    assert matches_pattern("cpe:2.3:o:microsoft:windows_11_24h2:-:*:*:*:*:*:x64:*", "cpe:2.3:o:microsoft:windows_11*")
    assert validate_pattern("cpe:2.3:a:microsoft:teams") and not validate_pattern("microsoft teams")


def test_derive_precedence_and_kev_independent_of_cvss():
    d = derive(
        {
            "msrc": {
                "title": "Windows Kernel EoP",
                "severity": "Important",
                "cvss": {"score": 6.5, "vector": "v", "version": "3.1"},
            },
            "nvd": {"description": "A flaw.", "cvss": {"score": 7.8, "vector": "n", "version": "3.1"}},
            "kev": {"name": "x", "date_added": "2026-12-01", "due_date": "2026-12-22"},
        }
    )
    assert d["title"] == "Windows Kernel EoP" and d["cvss_score"] == 7.8 and d["severity"] == "high"
    assert d["exploited"] and d["is_kev"] and d["sources"] == ["kev", "msrc", "nvd"]
    low = derive(
        {"kev": {"name": "Low-score but exploited", "date_added": "2026-12-01"}, "nvd": {"cvss": {"score": 3.1}}}
    )
    assert low["severity"] == "low" and low["exploited"] is True


def test_msrc_exploit_flags():
    assert _exploit_flags("Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected") == (
        True,
        False,
    )
    assert _exploit_flags("Publicly Disclosed:Yes;Exploited:No") == (False, True)


MSRC_VULN = {
    "CVE": "CVE-2026-1000",
    "Title": {"Value": "Windows Kernel Elevation of Privilege Vulnerability"},
    "Notes": [{"Title": "Description", "Type": 2, "Value": "<p>An EoP exists.</p>"}],
    "Threats": [
        {"Type": 0, "Description": {"Value": "Elevation of Privilege"}, "ProductID": ["1"]},
        {
            "Type": 1,
            "Description": {
                "Value": "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected"
            },
        },
        {"Type": 3, "Description": {"Value": "Important"}, "ProductID": ["1"]},
    ],
    "CVSSScoreSets": [{"BaseScore": 7.8, "Vector": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "ProductID": ["1"]}],
    "ProductStatuses": [{"Type": 3, "ProductID": ["1", "2"]}],
    "Remediations": [
        {
            "Type": 2,
            "SubType": "Security Update",
            "Description": {"Value": "5132043"},
            "URL": "https://catalog.example/kb",
            "FixedBuild": "10.0.26100.9911",
            "ProductID": ["1"],
        },
        {"Type": 1, "Description": {"Value": "Block port 445."}, "ProductID": ["1"]},
    ],
    "RevisionHistory": [{"Date": "2026-11-11T08:00:00"}],
}
MSRC_NAMES = {"1": "Windows 11 Version 24H2 for x64-based Systems", "2": "Microsoft SharePoint Online"}


def test_parse_msrc_vulnerability():
    view, affected = parse_vulnerability(MSRC_VULN, MSRC_NAMES)
    assert view["exploited"] and view["severity"] == "Important" and view["cvss"]["score"] == 7.8
    assert view["patches"][0]["kb"] == "KB5132043" and "Block port 445" in view["mitigations"]
    win = next(a for a in affected if a["product_name"].startswith("Windows 11"))
    assert win["fixed_build"] == "10.0.26100.9911" and win["kb_articles"] == ["KB5132043"]


NVD_CVE = {
    "id": "CVE-2026-2000",
    "published": "2026-12-01T10:00:00.000",
    "lastModified": "2026-12-02T10:00:00.000",
    "vulnStatus": "Analyzed",
    "descriptions": [{"lang": "en", "value": "Use after free in Google Chrome prior to 131.0.6778.108 allows RCE."}],
    "metrics": {
        "cvssMetricV31": [
            {"type": "Primary", "cvssData": {"baseScore": 8.8, "vectorString": "CVSS:3.1/AV:N", "version": "3.1"}}
        ]
    },
    "weaknesses": [{"description": [{"value": "CWE-416"}]}],
    "configurations": [
        {
            "nodes": [
                {
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
                            "versionEndExcluding": "131.0.6778.108",
                        }
                    ]
                }
            ]
        }
    ],
    "references": [{"url": "https://chromereleases.googleblog.com/x", "tags": ["Patch", "Release Notes"]}],
}


def test_parse_nvd_cve():
    view, affected = parse_cve(NVD_CVE)
    assert view["cvss"]["score"] == 8.8 and view["cwes"] == ["CWE-416"]
    assert affected[0]["version_end_excluding"] == "131.0.6778.108"


# --- matching ------------------------------------------------------------------------------------


def _product(db, **kw):
    p = Product(name=kw.pop("name", "Google Chrome"), vendor=kw.pop("vendor", "Google"), **kw)
    db.add(p)
    db.commit()
    return p


def _vuln(db, cve="CVE-2026-2000", nvd=NVD_CVE, msrc=None, kev=None):
    if nvd:
        view, aff = parse_cve(nvd)
        upsert_view(db, cve, "nvd", view, aff)
    if msrc:
        view, aff = parse_vulnerability(msrc, MSRC_NAMES)
        upsert_view(db, cve, "msrc", view, aff)
    if kev:
        upsert_view(db, cve, "kev", kev)
    db.commit()
    return db.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve))


CUTOFF = utcnow() - timedelta(days=365)


def test_structured_match_without_versions_is_potential(db):
    v = _vuln(db)
    p = _product(db, cpe_patterns=["cpe:2.3:a:google:chrome"])
    r = match_one(v, CompiledProduct(p), text_cutoff=CUTOFF)
    assert r.confidence == "potential" and any("no deployed versions" in x for x in r.reasons)


def test_deployed_version_in_range_is_confirmed_and_patched_version_is_not_matched(db):
    v = _vuln(db)
    vulnerable = _product(db, cpe_patterns=["cpe:2.3:a:google:chrome"], deployed_versions=["131.0.6778.86"])
    r = match_one(v, CompiledProduct(vulnerable), text_cutoff=CUTOFF)
    assert r.confidence == "confirmed" and r.versions == ["131.0.6778.86"]
    patched = _product(
        db, name="Chrome patched", cpe_patterns=["cpe:2.3:a:google:chrome"], deployed_versions=["131.0.6778.140"]
    )
    assert match_one(v, CompiledProduct(patched), text_cutoff=CUTOFF) is None


def test_msrc_fixed_build_confirms_windows(db):
    v = _vuln(db, cve="CVE-2026-1000", nvd=None, msrc=MSRC_VULN)
    p = _product(
        db,
        name="Windows 11",
        vendor="Microsoft",
        msrc_product_patterns=["Windows 11 Version*"],
        deployed_versions=["10.0.26100.4652", "10.0.22631.5624"],
    )
    r = match_one(v, CompiledProduct(p), text_cutoff=CUTOFF)
    assert r.confidence == "confirmed" and r.versions == ["10.0.26100.4652"]
    assert any("KB5132043" in x for x in r.reasons)


def test_cloud_service_listed_by_msrc_is_confirmed(db):
    v = _vuln(db, cve="CVE-2026-1000", nvd=None, msrc=MSRC_VULN)
    p = _product(
        db,
        name="Microsoft SharePoint Online",
        vendor="Microsoft",
        is_cloud_service=True,
        msrc_product_patterns=["Microsoft SharePoint Online*"],
    )
    assert match_one(v, CompiledProduct(p), text_cutoff=CUTOFF).confidence == "confirmed"


def test_text_only_match_is_unconfirmed_and_limited_in_time(db):
    kev = {
        "name": "Huntress Agent privilege escalation",
        "vendor": "Huntress",
        "product": "Agent",
        "date_added": "2026-12-01",
    }
    v = _vuln(db, cve="CVE-2026-3000", nvd=None, kev=kev)
    p = _product(db, name="Huntress", vendor="Huntress", aliases=["Huntress"])
    assert match_one(v, CompiledProduct(p), text_cutoff=CUTOFF).confidence == "unconfirmed"
    old = _vuln(db, cve="CVE-2017-1", nvd=None, kev={**kev, "date_added": "2017-05-01"})
    assert match_one(old, CompiledProduct(p), text_cutoff=CUTOFF) is None


def test_rematch_creates_updates_and_removes(db):
    _vuln(db)
    p = _product(db, cpe_patterns=["cpe:2.3:a:google:chrome"])
    rematch(db)
    db.commit()
    m = db.scalar(select(VulnerabilityMatch))
    assert m.confidence == "potential"
    p.deployed_versions = ["131.0.6778.86"]
    rematch(db, product_ids=[p.id])
    db.commit()
    db.refresh(m)
    assert m.confidence == "confirmed"
    p.deployed_versions = ["131.0.6778.140"]
    rematch(db, product_ids=[p.id])
    db.commit()
    assert db.scalar(select(func.count()).select_from(VulnerabilityMatch)) == 0


# --- store & history ----------------------------------------------------------------------------


def test_history_records_creation_and_changes(db):
    v = _vuln(db)
    upsert_view(db, v.cve_id, "kev", {"name": "exploited", "date_added": "2026-12-05", "due_date": "2026-12-26"})
    db.commit()
    hist = db.scalars(select(VulnerabilityHistory).order_by(VulnerabilityHistory.id)).all()
    assert hist[0].changes == {"created": True}
    assert hist[1].changes["is_kev"] == {"old": False, "new": True}
    assert hist[1].changes["exploited"]["new"] is True
    n = db.scalar(select(func.count()).select_from(VulnerabilityHistory))
    upsert_view(db, v.cve_id, "kev", {"name": "exploited", "date_added": "2026-12-05", "due_date": "2026-12-26"})
    db.commit()
    assert db.scalar(select(func.count()).select_from(VulnerabilityHistory)) == n  # identical view → no history


# --- collectors with mocked HTTP ----------------------------------------------------------------


def _fetcher(routes):
    def handler(req):
        for prefix, resp in routes.items():
            if str(req.url).startswith(prefix):
                return resp(req) if callable(resp) else resp
        return httpx.Response(404)

    return Fetcher(transport=httpx.MockTransport(handler), sleep=lambda s: None, min_interval=0)


def test_collect_kev(db):
    catalog = {
        "catalogVersion": "2026.12.07",
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-4000",
                "vendorProject": "Microsoft",
                "product": "Windows",
                "vulnerabilityName": "Windows SMB RCE",
                "dateAdded": "2026-12-05",
                "dueDate": "2026-12-26",
                "shortDescription": "RCE.",
                "requiredAction": "Apply updates.",
                "knownRansomwareCampaignUse": "Known",
                "notes": "https://msrc.microsoft.com/x ; https://nvd.nist.gov/y",
                "cwes": ["CWE-787"],
            }
        ],
    }
    f = _fetcher(
        {"https://www.cisa.gov/": httpx.Response(200, content=json.dumps(catalog).encode(), headers={"etag": '"k1"'})}
    )
    c = collect_kev(db, f)
    db.commit()
    v = db.scalar(select(Vulnerability))
    assert (
        c.new == 1
        and v.is_kev
        and v.exploited
        and v.kev_ransomware == "Known"
        and v.kev_due_date.isoformat() == "2026-12-26"
    )
    assert {r["url"] for r in v.references} >= {"https://msrc.microsoft.com/x", "https://nvd.nist.gov/y"}


def test_collect_msrc_only_changed_recent_documents(db):
    updates = {
        "value": [
            {
                "ID": "2026-Nov",
                "InitialReleaseDate": "2026-11-11T08:00:00Z",
                "CurrentReleaseDate": "2026-12-01T00:00:00Z",
                "CvrfUrl": "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov",
            },
            {
                "ID": "2024-Jan",
                "InitialReleaseDate": "2024-01-09T08:00:00Z",
                "CurrentReleaseDate": "2026-12-01T00:00:00Z",
                "CvrfUrl": "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2024-Jan",
            },
        ]
    }
    linux_only = {**MSRC_VULN, "CVE": "CVE-2026-1001", "ProductStatuses": [{"Type": 3, "ProductID": ["9"]}]}
    doc = {
        "ProductTree": {
            "FullProductName": [{"ProductID": k, "Value": v} for k, v in {**MSRC_NAMES, "9": "azl3 kernel 6.6"}.items()]
        },
        "Vulnerability": [MSRC_VULN, linux_only],
    }
    calls = []

    def doc_handler(req):
        calls.append(str(req.url))
        return httpx.Response(200, content=json.dumps(doc).encode())

    routes = {
        "https://api.msrc.microsoft.com/cvrf/v3.0/updates": httpx.Response(200, content=json.dumps(updates).encode()),
        "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/": doc_handler,
    }
    c = collect_msrc(db, _fetcher(routes), months=3, skip_prefixes=("azl",), now=NOW)
    assert (c.new, c.skipped) == (1, 1) and calls == ["https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov"]
    collect_msrc(db, _fetcher(routes), months=3, skip_prefixes=("azl",), now=NOW)
    assert len(calls) == 1  # unchanged revision → not downloaded again


def test_collect_nvd_initial_and_incremental(db):
    _product(db, cpe_patterns=["cpe:2.3:a:google:chrome", "cpe:2.3:o:microsoft:windows_11*"])
    old = {**NVD_CVE, "id": "CVE-2019-0001", "published": "2019-01-01T00:00:00.000"}
    seen_params = []

    def handler(req):
        seen_params.append(dict(req.url.params))
        return httpx.Response(
            200, content=json.dumps({"totalResults": 2, "vulnerabilities": [{"cve": NVD_CVE}, {"cve": old}]}).encode()
        )

    f = _fetcher({"https://services.nvd.nist.gov/": handler})
    c = collect_nvd(db, f, initial_days=120, max_age_days=365, now=NOW)
    db.commit()
    assert c.new == 1 and c.skipped == 1  # the 2019 CVE re-analysed by NVD is not imported
    assert seen_params[0]["virtualMatchString"] == "cpe:2.3:a:google:chrome" and "pubStartDate" in seen_params[0]
    assert len(seen_params) == 1  # wildcard patterns are never queried
    collect_nvd(db, f, initial_days=120, max_age_days=365, now=NOW + timedelta(days=1))
    assert "lastModStartDate" in seen_params[1]


# --- API ---------------------------------------------------------------------------------------


def test_vulnerability_api_and_product_rematch(client, db):
    _vuln(
        db, cve="CVE-2026-1000", nvd=None, msrc=MSRC_VULN, kev={"name": "x", "date_added": utcnow().date().isoformat()}
    )
    _vuln(db)
    csrf = login(client)
    h = {"X-CSRF-Token": csrf}
    r = client.post(
        "/api/products",
        headers=h,
        json={"name": "Google Chrome", "vendor": "Google", "cpe_patterns": ["cpe:2.3:a:google:chrome"]},
    )
    assert r.status_code == 201 and r.json()["match_counts"] == {"potential": 1}
    win = client.post(
        "/api/products",
        headers=h,
        json={
            "name": "Windows 11",
            "vendor": "Microsoft",
            "msrc_product_patterns": ["Windows 11 Version*"],
            "deployed_versions": ["10.0.26100.4652"],
        },
    ).json()
    assert win["match_counts"] == {"confirmed": 1}

    page = client.get("/api/vulnerabilities").json()
    assert page["total"] == 2 and page["items"][0]["cve_id"] == "CVE-2026-1000"  # exploited first
    first = page["items"][0]
    assert first["is_kev"] and first["best_confidence"] == "confirmed" and "msrc" in first["links"]
    assert client.get("/api/vulnerabilities", params={"exploited": True}).json()["total"] == 1
    assert client.get("/api/vulnerabilities", params={"confidence": "confirmed"}).json()["total"] == 1
    assert client.get("/api/vulnerabilities", params={"q": "2000"}).json()["total"] == 1

    detail = client.get("/api/vulnerabilities/cve-2026-1000").json()
    assert detail["matches"][0]["reasons"] and detail["history"] and detail["affected"]
    assert client.get("/api/vulnerabilities/CVE-1999-0001").status_code == 404

    r = client.patch(f"/api/products/{win['id']}", headers=h, json={"deployed_versions": ["10.0.26100.9999"]})
    assert r.json()["match_counts"] == {}  # patched build → no longer matched
    bad = client.patch(f"/api/products/{win['id']}", headers=h, json={"cpe_patterns": ["windows"]})
    assert bad.status_code == 422
    assert client.post("/api/products", headers=h, json={"name": "Google Chrome"}).status_code == 409

    d = client.get("/api/dashboard").json()["vulnerabilities"]
    assert d["new_today"] == 1 and d["exploited"] == 0  # the exploited one is patched now
    assert client.delete(f"/api/products/{win['id']}", headers=h).status_code == 204


@pytest.mark.parametrize("bad", [["10.0.x"], ["abc"]])
def test_product_version_validation(client, bad):
    csrf = login(client)
    r = client.post("/api/products", headers={"X-CSRF-Token": csrf}, json={"name": "X", "deployed_versions": bad})
    assert r.status_code == 422 if bad == ["abc"] else r.status_code == 201
