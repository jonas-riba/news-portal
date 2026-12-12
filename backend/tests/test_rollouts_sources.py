"""Kept-current products, the Patch Tuesday rollout checklist and source health."""

from datetime import timedelta

from sqlalchemy import select

from app.config import get_settings
from app.models import (
    Product,
    Source,
    User,
    Vulnerability,
    VulnerabilityAffected,
    VulnerabilityMatch,
    VulnerabilityTriage,
)
from app.models.base import utcnow
from app.news.source_health import advice_for, problem_sources, source_health
from app.notify.service import sources_problem
from app.services.attention import attention
from app.vulns.matching import rematch
from app.vulns.rollouts import pending_rollout

from .conftest import login
from .test_vulns import _product, _vuln

# --- kept current -----------------------------------------------------------------------------------


def _chrome(db, window, days_ago):
    v = _vuln(db)
    v.published_at = utcnow() - timedelta(days=days_ago)
    p = _product(db, cpe_patterns=["cpe:2.3:a:google:chrome"], update_window_days=window)
    db.commit()
    rematch(db)
    db.commit()
    return v, p, db.scalar(select(VulnerabilityMatch))


def test_kept_current_drops_old_fixes(db):
    _, _, m = _chrome(db, window=30, days_ago=90)
    assert m is None  # the fix is 90 days old, updates are installed within 30


def test_kept_current_keeps_recent_fixes_potential(db):
    _, _, m = _chrome(db, window=30, days_ago=5)
    assert m.confidence == "potential"
    assert any("update released 5 days ago" in r for r in m.reasons)


def test_kept_current_keeps_cves_without_a_known_fix(db):
    v = _vuln(db)
    v.published_at = utcnow() - timedelta(days=200)
    for a in db.scalars(select(VulnerabilityAffected)).all():
        a.version_end_excluding = None
    _product(db, cpe_patterns=["cpe:2.3:a:google:chrome"], update_window_days=30)
    rematch(db)
    db.commit()
    m = db.scalar(select(VulnerabilityMatch))
    assert m.confidence == "potential" and any("no fixed version is known" in r for r in m.reasons)


def test_deployed_versions_take_precedence_over_kept_current(db):
    v = _vuln(db)
    v.published_at = utcnow() - timedelta(days=200)
    _product(db, cpe_patterns=["cpe:2.3:a:google:chrome"], update_window_days=30, deployed_versions=["131.0.6778.86"])
    rematch(db)
    db.commit()
    assert db.scalar(select(VulnerabilityMatch)).confidence == "confirmed"


def test_products_api_sets_the_window_and_rematches(client, db):
    v = _vuln(db)
    v.published_at = utcnow() - timedelta(days=90)
    p = _product(db, cpe_patterns=["cpe:2.3:a:google:chrome"])
    rematch(db)
    db.commit()
    h = {"X-CSRF-Token": login(client)}
    assert client.get("/api/products").json()[0]["match_counts"] == {"potential": 1}
    r = client.patch(f"/api/products/{p.id}", headers=h, json={"update_window_days": 30})
    assert r.status_code == 200 and r.json()["update_window_days"] == 30
    assert r.json()["match_counts"] == {}
    assert client.patch(f"/api/products/{p.id}", headers=h, json={"update_window_days": 0}).status_code == 422
    r = client.patch(f"/api/products/{p.id}", headers=h, json={"update_window_days": None})
    assert r.json()["update_window_days"] is None and r.json()["match_counts"] == {"potential": 1}


# --- Patch Tuesday rollout checklist -----------------------------------------------------------------


def _release(db, days_ago=10, release="2026-Dec"):
    """Two products; CVE A affects only Windows, CVE B affects Windows and Office."""
    # MSRC dates carry no UTC offset ("2026-12-09T08:00:00")
    published = (utcnow() - timedelta(days=days_ago)).replace(tzinfo=None).isoformat(timespec="seconds")
    win = Product(name="Windows 11", vendor="Microsoft")
    office = Product(name="Office", vendor="Microsoft")
    a = Vulnerability(cve_id="CVE-2026-0001", msrc_release=release, source_data={"msrc": {"published": published}})
    b = Vulnerability(cve_id="CVE-2026-0002", msrc_release=release, source_data={"msrc": {"published": published}})
    db.add_all([win, office, a, b])
    db.flush()
    db.add_all(
        [
            VulnerabilityMatch(vulnerability_id=a.id, product_id=win.id, confidence="potential"),
            VulnerabilityMatch(vulnerability_id=b.id, product_id=win.id, confidence="potential"),
            VulnerabilityMatch(vulnerability_id=b.id, product_id=office.id, confidence="confirmed"),
        ]
    )
    db.commit()
    return win, office, a, b


def _status(db, v):
    db.expire_all()
    row = db.get(VulnerabilityTriage, v.id)
    return row.status if row else "open"


def test_rollout_marks_cves_patched_when_all_products_are_done(client, db):
    win, office, a, b = _release(db)
    h = {"X-CSRF-Token": login(client)}
    url = "/api/patch-tuesday/2026-Dec/rollouts"

    r = client.put(f"{url}/{win.id}", headers=h, json={"done": True})
    assert r.status_code == 200 and r.json()["patched"] == 1
    assert _status(db, a) == "patched" and _status(db, b) == "open"  # B still waits for Office

    detail = client.get("/api/patch-tuesday/2026-Dec").json()
    assert detail["checklist"] == {"products": 2, "rolled_out": 1}
    row = next(p for p in detail["products"] if p["product_id"] == win.id)
    assert row["rollout"]["done_by"] == "admin"
    assert next(p for p in detail["products"] if p["product_id"] == office.id)["rollout"] is None
    listed = next(x for x in client.get("/api/patch-tuesday").json() if x["release"] == "2026-Dec")
    assert (listed["products"], listed["rolled_out"]) == (2, 1)

    assert client.put(f"{url}/{office.id}", headers=h, json={"done": True}).json()["patched"] == 1
    assert _status(db, b) == "patched"

    # unticking does not reopen
    assert client.put(f"{url}/{win.id}", headers=h, json={"done": False}).json()["patched"] == 0
    assert _status(db, a) == "patched"
    assert client.get("/api/patch-tuesday/2026-Dec").json()["checklist"]["rolled_out"] == 1

    other = Product(name="Unrelated", vendor="x")
    db.add(other)
    db.commit()
    assert client.put(f"{url}/{other.id}", headers=h, json={"done": True}).status_code == 404


def test_rollout_keeps_handled_decisions(client, db):
    win, _, a, _ = _release(db)
    db.add(VulnerabilityTriage(vulnerability_id=a.id, status="not_affected", note="no such feature"))
    db.commit()
    h = {"X-CSRF-Token": login(client)}
    assert client.put(f"/api/patch-tuesday/2026-Dec/rollouts/{win.id}", headers=h, json={"done": True}).json() == {
        "release": "2026-Dec",
        "product_id": win.id,
        "done": True,
        "patched": 0,
    }
    assert _status(db, a) == "not_affected"


def test_rollout_reminder(client, db):
    settings = get_settings()
    admin = db.scalar(select(User).where(User.username == "admin"))
    assert pending_rollout(db) is None
    win, office, _, _ = _release(db, days_ago=3)
    assert pending_rollout(db) is None  # not yet a week old
    assert pending_rollout(db, utcnow() + timedelta(days=5)) == {
        "release": "2026-Dec",
        "products": 2,
        "missing": 2,
        "released_at": pending_rollout(db, utcnow() + timedelta(days=5))["released_at"],
    }
    item = next(
        i for i in attention(db, settings, admin.id, utcnow() + timedelta(days=5))["items"] if i["key"] == "rollout"
    )
    assert item["level"] == "warning" and item["href"] == "/patch-tuesday?release=2026-Dec"
    assert "2 of 2 products" in item["title"]

    h = {"X-CSRF-Token": login(client)}
    for p in (win, office):
        client.put(f"/api/patch-tuesday/2026-Dec/rollouts/{p.id}", headers=h, json={"done": True})
    assert pending_rollout(db, utcnow() + timedelta(days=5)) is None


def test_rollout_reminder_checks_both_spellings_of_a_month(db):
    _release(db, days_ago=10, release="Dec-2026")
    p = db.scalar(select(Product).where(Product.name == "Windows 11"))
    v = Vulnerability(
        cve_id="CVE-2026-0003",
        msrc_release="2026-Dec",
        source_data={"msrc": {"published": (utcnow() - timedelta(days=10)).isoformat()}},
    )
    db.add(v)
    db.flush()
    db.add(VulnerabilityMatch(vulnerability_id=v.id, product_id=p.id, confidence="potential"))
    db.commit()
    from app.vulns.rollouts import set_rollout

    for pid in {m.product_id for m in db.scalars(select(VulnerabilityMatch)).all()}:
        set_rollout(db, "Dec-2026", pid, True, "", None)
    db.commit()
    assert pending_rollout(db)["release"] == "2026-Dec"


# --- source health -----------------------------------------------------------------------------------


def _src(db, key, **kw):
    s = Source(key=key, name=key.title(), kind="rss", section="news", url=f"https://example.com/{key}", **kw)
    db.add(s)
    db.commit()
    return s


def test_source_health_states():
    now = utcnow()
    s = Source(key="x", name="X", kind="rss", url="https://x", enabled=True, created_at=now - timedelta(days=100))
    assert source_health(s, None, now)["state"] == "pending"
    s.last_success_at = now - timedelta(hours=2)
    assert source_health(s, now - timedelta(days=1), now)["state"] == "ok"
    assert source_health(s, now - timedelta(days=70), now)["state"] == "quiet"
    s.last_error = "HTTP 404 for https://x after 3 attempts"
    assert source_health(s, None, now)["state"] == "failing"
    s.last_success_at = now - timedelta(days=4)
    h = source_health(s, None, now)
    assert h["state"] == "broken" and h["days"] == 4 and "moved" in h["advice"]
    s.enabled = False
    assert source_health(s, None, now)["state"] == "disabled"


def test_advice_follows_the_error():
    assert "refuses automated access" in advice_for("HTTP 403 for https://x")
    assert "server errors" in advice_for("HTTP 503 for https://x after 3 attempts")
    assert "does not answer" in advice_for("ConnectTimeout: timed out for https://x")
    assert "readable feed" in advice_for("not a valid RSS/Atom feed: syntax error")
    assert "readable feed" in advice_for("no dated items found — the page layout may have changed")
    assert "Check the address" in advice_for("something odd")


def test_broken_sources_in_attention_api_and_digest(client, db):
    now = utcnow()
    broken = _src(
        db, "gone", last_error="HTTP 410 for https://example.com/gone", last_success_at=now - timedelta(days=5)
    )
    _src(db, "hiccup", last_error="HTTP 502", last_success_at=now - timedelta(hours=3))
    _src(db, "fine", last_success_at=now)
    assert [s.key for s in problem_sources(db)["broken"]] == ["gone"]

    admin = db.scalar(select(User).where(User.username == "admin"))
    items = {i["key"]: i for i in attention(db, get_settings(), admin.id)["items"]}
    assert items["sources-broken"]["count"] == 1 and "Gone" in items["sources-broken"]["detail"]
    assert items["sources"]["count"] == 1  # the temporary one only

    login(client)
    health = {s["key"]: s["health"] for s in client.get("/api/sources").json()}
    assert health["gone"]["state"] == "broken" and health["hiccup"]["state"] == "failing"
    assert health["fine"]["state"] == "ok"

    assert "Gone" in sources_problem(db)
    broken.enabled = False
    db.commit()
    assert sources_problem(db) is None
