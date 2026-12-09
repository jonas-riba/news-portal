"""Notifications: settings API, digest content, delivery to Teams / email, no repeats, test message."""

from datetime import timedelta

import httpx
import pytest
from pydantic import SecretStr

from app.config import get_settings
from app.models import Article, Incident, Source
from app.models.base import utcnow
from app.notify import channels, service
from app.notify.digest import build_digest
from app.vulns.matching import rematch
from app.vulns.store import upsert_view
from app.vulns.triage import set_triage

from .conftest import login
from .test_vulns import _product, _vuln

TEAMS_URL = "https://prod-01.westeurope.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?sig=secret"


def _settings(**kw):
    base = {
        "teams_webhook_url": SecretStr(TEAMS_URL),
        "smtp_host": "smtp.example.com",
        "smtp_from": "portal@example.com",
    }
    return get_settings().model_copy(update={**base, **kw})


def _data(db):
    now = utcnow()
    news = Source(key="n", name="Intune Blog", kind="rss", url="https://example.com/n")
    inc = Source(
        key="i", name="ransomware.live", kind="ransomware_live", section="incidents", url="https://example.com/i"
    )
    db.add_all([news, inc])
    db.flush()

    def article(n, importance, published):
        return Article(
            source_id=news.id,
            external_id=str(n),
            title=f"Article {n} [{importance}]",
            normalized_title=f"article {n}",
            url=f"https://example.com/a{n}",
            canonical_url=f"https://example.com/a{n}",
            published_at=published,
            content_hash=str(n),
            importance=importance,
            relevance_score=80,
        )

    db.add_all(
        [
            article(1, "critical", now),
            article(2, "normal", now),  # not important enough
            article(3, "high", now - timedelta(days=60)),  # backfill of an old item
        ]
    )

    def incident(n, country):
        return Incident(
            source_id=inc.id,
            external_id=str(n),
            kind="ransomware",
            verification="claimed",
            organisation=f"Org {n}",
            title=f"Org {n}",
            summary="",
            url=f"https://example.com/i{n}",
            disclosed_at=now,
            country=country,
        )

    db.add_all([incident(1, "CH"), incident(2, "US")])
    v = _vuln(db)
    upsert_view(db, v.cve_id, "kev", {"name": "x", "date_added": now.date().isoformat()})
    _product(db, cpe_patterns=["cpe:2.3:a:google:chrome"])
    rematch(db)
    db.commit()
    return v


def test_digest_content(db):
    v = _data(db)
    now = utcnow() + timedelta(seconds=1)
    cfg = dict(service.DEFAULTS)
    d = build_digest(db, now - timedelta(days=1), now, cfg)
    assert [a["title"] for a in d.news] == ["Article 1 [critical]"]
    assert [x["cve_id"] for x in d.vulnerabilities] == [v.cve_id]
    assert d.vulnerabilities[0]["is_kev"] and d.vulnerabilities[0]["products"] == ["Google Chrome"]
    assert [i["title"] for i in d.incidents] == ["Org 1"]  # DACH only by default
    assert len(build_digest(db, now - timedelta(days=1), now, {**cfg, "incidents": "all"}).incidents) == 2
    assert build_digest(db, now - timedelta(days=1), now, {**cfg, "incidents": "off"}).incidents == []

    set_triage(db, v, "patched", "", None)
    db.commit()
    assert build_digest(db, now - timedelta(days=1), now, cfg).vulnerabilities == []  # decided → not reported
    # nothing is new after the window
    later = build_digest(db, now, now + timedelta(hours=1), cfg)
    assert later.empty


def test_rendering_escapes_and_links(db):
    _data(db)
    now = utcnow() + timedelta(seconds=1)
    d = build_digest(db, now - timedelta(days=1), now, dict(service.DEFAULTS))
    d.news[0]["title"] = "<script>alert(1)</script> [x](javascript:alert(1))"
    html = channels.render_html(d, "http://portal.lan:8000")
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert 'href="http://portal.lan:8000/security?q=CVE-2026-2000"' in html
    card = channels.adaptive_card(d, "http://portal.lan:8000")
    text = str(card)
    assert "application/vnd.microsoft.card.adaptive" in text and "Open portal" in text
    assert "](javascript:" not in text  # title brackets are neutralised
    assert "CVE-2026-2000" in channels.render_text(d, "")


def test_settings_api(client, db):
    h = {"X-CSRF-Token": login(client)}
    r = client.get("/api/notifications").json()
    assert r["config"]["incidents"] == "dach" and r["available"] == {"teams": False, "email": False}
    assert r["active"] == []
    bad = client.put("/api/notifications", headers=h, json={"email": True, "email_to": ["not-an-address"]})
    assert bad.status_code == 422
    bad = client.put("/api/notifications", headers=h, json={"portal_url": "javascript:alert(1)"})
    assert bad.status_code == 422
    ok = client.put(
        "/api/notifications",
        headers=h,
        json={"teams": True, "email": True, "email_to": ["it@example.com"], "portal_url": "http://10.0.0.5:8000/"},
    )
    assert ok.status_code == 200 and ok.json()["config"]["portal_url"] == "http://10.0.0.5:8000"
    assert client.post("/api/notifications/test", headers=h).status_code == 409  # secrets not configured
    assert "headline" in client.get("/api/notifications/preview").json()


def test_after_run_sends_once_and_retries_after_failure(db, monkeypatch):
    _data(db)
    service.save_config(db, {**service.DEFAULTS, "teams": True, "portal_url": "http://portal.lan"}, None)
    db.commit()
    sent = []
    status = {"code": 202}

    def handler(req):
        sent.append(req)
        return httpx.Response(status["code"], text="boom" if status["code"] >= 300 else "")

    real = channels.send_teams
    monkeypatch.setattr(
        channels, "send_teams", lambda s, payload: real(s, payload, transport=httpx.MockTransport(handler))
    )
    settings = _settings()

    status["code"] = 500  # Teams down: nothing delivered, window stays
    r = service.notify_after_run(db, settings)
    db.commit()
    assert "HTTP 500" in r["channels"]["teams"] and "sig=secret" not in r["channels"]["teams"]
    assert "window_end" not in service.load_state(db)

    status["code"] = 202
    r = service.notify_after_run(db, settings)
    db.commit()
    assert r["channels"] == {"teams": "ok"} and len(sent) == 2
    assert b"CVE-2026-2000" in sent[-1].content

    r = service.notify_after_run(db, settings)  # nothing new since → nothing sent
    db.commit()
    assert r["skipped"] == "nothing new" and len(sent) == 2


def test_email_delivery(db, monkeypatch):
    _data(db)
    service.save_config(db, {**service.DEFAULTS, "email": True, "email_to": ["it@example.com"]}, None)
    db.commit()
    seen = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            seen["server"] = (host, port)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context):
            seen["tls"] = True

        def login(self, user, password):
            seen["login"] = (user, password)

        def send_message(self, msg):
            seen["msg"] = msg

    monkeypatch.setattr(channels.smtplib, "SMTP", FakeSMTP)
    settings = _settings(teams_webhook_url=None, smtp_username="portal", smtp_password=SecretStr("pw"))
    r = service.notify_after_run(db, settings)
    assert r["channels"] == {"email": "ok"}
    assert seen["server"] == ("smtp.example.com", 587) and seen["tls"] and seen["login"] == ("portal", "pw")
    assert seen["msg"]["To"] == "it@example.com" and "vulnerabilit" in seen["msg"]["Subject"]


@pytest.mark.parametrize("problem_status", ["partial", "failed"])
def test_run_problems_are_reported_even_without_news(db, monkeypatch, problem_status):
    from app.models import CollectionRun

    service.save_config(db, {**service.DEFAULTS, "teams": True}, None)
    run = CollectionRun(trigger="scheduled", status=problem_status, error_summary="2 of 5 news sources failed")
    db.add(run)
    db.commit()
    payloads = []
    monkeypatch.setattr(channels, "send_teams", lambda s, payload: payloads.append(payload))
    r = service.notify_after_run(db, _settings(), run)
    assert r["channels"] == {"teams": "ok"} and "2 of 5 news sources failed" in str(payloads[0])
