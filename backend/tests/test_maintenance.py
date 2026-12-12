"""Data retention, backup monitoring and housekeeping."""

from datetime import timedelta

from sqlalchemy import func, select

from app.collectors.base import CollectedItem
from app.config import get_settings
from app.models import AppSetting, Article, ArticleUserState, CollectionRun, Incident, Source, User
from app.models.base import utcnow
from app.news.ingest import ingest_items
from app.notify import channels, service
from app.services.maintenance import (
    apply_retention,
    backup_problem,
    backup_status,
    save_retention,
)

from .conftest import login


def _source(db, key="n", section="news", kind="rss"):
    s = Source(key=key, name=key, kind=kind, section=section, url=f"https://example.com/{key}")
    db.add(s)
    db.flush()
    return s


def _article(db, src, n, age_days):
    a = Article(
        source_id=src.id,
        external_id=str(n),
        title=f"Article {n}",
        normalized_title=f"article {n}",
        url=f"https://example.com/a{n}",
        canonical_url=f"https://example.com/a{n}",
        published_at=utcnow() - timedelta(days=age_days),
        content_hash=str(n),
    )
    db.add(a)
    db.flush()
    return a


def _incident(db, src, n, age_days):
    db.add(
        Incident(
            source_id=src.id,
            external_id=str(n),
            kind="breach",
            verification="verified",
            title=f"Breach {n}",
            url=f"https://example.com/i{n}",
            disclosed_at=utcnow() - timedelta(days=age_days),
        )
    )


def test_retention_is_off_by_default_and_prunes_when_enabled(db):
    news, inc = _source(db), _source(db, "i", "incidents", "hibp")
    _article(db, news, 1, 10)
    old = _article(db, news, 2, 400)
    kept = _article(db, news, 3, 500)
    admin = db.scalar(select(User))
    db.add(ArticleUserState(user_id=admin.id, article_id=kept.id, is_bookmarked=True))
    _incident(db, inc, 1, 5)
    _incident(db, inc, 2, 200)
    db.add(CollectionRun(trigger="scheduled", status="succeeded", queued_at=utcnow() - timedelta(days=500)))
    db.add(CollectionRun(trigger="scheduled", status="succeeded"))
    db.commit()

    stats = apply_retention(db)
    assert stats == {"articles": 0, "incidents": 0, "runs": 1}  # only run history is always pruned

    save_retention(db, {"enabled": True, "articles_days": 365, "incidents_days": 90}, None)
    db.commit()
    assert apply_retention(db) == {"articles": 1, "incidents": 1, "runs": 0}
    db.commit()
    ids = set(db.scalars(select(Article.id)).all())
    assert old.id not in ids and kept.id in ids  # bookmarked survives
    assert db.scalar(select(func.count()).select_from(Incident)) == 1


def test_ingest_skips_items_older_than_retention(db):
    src = _source(db)
    save_retention(db, {"enabled": True, "articles_days": 90}, None)
    db.commit()
    items = [
        CollectedItem(external_id="new", title="Intune news", url="https://example.com/x", published_at=utcnow()),
        CollectedItem(
            external_id="old",
            title="Old Intune news",
            url="https://example.com/y",
            published_at=utcnow() - timedelta(days=120),
        ),
    ]
    counts = ingest_items(db, src, items)
    assert counts.new == 1 and counts.skipped == 1


def test_retention_api_validation(client):
    h = {"X-CSRF-Token": login(client)}
    assert client.get("/api/retention").json() == {"enabled": False, "articles_days": 365, "incidents_days": 365}
    r = client.put("/api/retention", headers=h, json={"enabled": True, "articles_days": 180, "incidents_days": 90})
    assert r.status_code == 200 and r.json()["articles_days"] == 180
    bad = {"enabled": True, "articles_days": 5, "incidents_days": 90}
    assert client.put("/api/retention", headers=h, json=bad).status_code == 422


def _record_backup(db, hours_ago: float):
    at = (utcnow() - timedelta(hours=hours_ago)).isoformat()
    row = db.get(AppSetting, "backup.last")
    value = {"at": at, "file": "news-portal-20261210-020000.dump", "size": 123456}
    if row is None:
        db.add(AppSetting(key="backup.last", value=value))
    else:
        row.value = value
    db.commit()


def test_backup_status_and_digest_warning(client, db):
    settings = get_settings()
    assert backup_status(db, settings)["recorded"] is False
    assert backup_problem(db, settings) is None  # never configured → no nagging

    _record_backup(db, 3)
    b = backup_status(db, settings)
    assert b["recorded"] and not b["stale"] and b["size"] == 123456
    assert backup_problem(db, settings) is None

    _record_backup(db, 80)
    assert backup_status(db, settings)["stale"] is True
    assert "3.3 days old" in backup_problem(db, settings)

    login(client)
    status = client.get("/api/system/status").json()
    assert status["backup"]["stale"] is True and status["database_size"] > 0


def test_stale_backup_is_reported_even_without_news(db, monkeypatch):
    _record_backup(db, 80)
    service.save_config(db, {**service.DEFAULTS, "teams": True}, None)
    db.commit()
    sent = []
    monkeypatch.setattr(channels, "send_teams", lambda s, payload: sent.append(payload))
    settings = get_settings().model_copy(update={"teams_webhook_url": "https://example.invalid/hook"})
    r = service.notify_after_run(db, settings)
    assert r["channels"] == {"teams": "ok"} and "backup" in str(sent[0])


def test_standing_problems_are_reported_once_a_day(db, monkeypatch):
    _record_backup(db, 80)
    service.save_config(db, {**service.DEFAULTS, "teams": True}, None)
    db.commit()
    sent = []
    monkeypatch.setattr(channels, "send_teams", lambda s, payload: sent.append(payload))
    settings = get_settings().model_copy(
        update={"teams_webhook_url": "https://example.invalid/hook", "scheduler_timezone": "Europe/Zurich"}
    )
    morning = utcnow().replace(hour=5, minute=10, second=0, microsecond=0)  # 06:10 Zurich in winter
    first = service.notify_after_run(db, settings, now=morning)
    assert first["channels"] == {"teams": "ok"} and len(sent) == 1
    # the noon run: same old backup, nothing new → no second message
    noon = service.notify_after_run(db, settings, now=morning + timedelta(hours=6))
    assert noon.get("skipped") == "nothing new" and len(sent) == 1
    # a new problem (a partial run) is reported at once; the backup is not repeated in it
    run = CollectionRun(trigger="scheduled", status="partial", error_summary="1 of 25 news sources failed")
    db.add(run)
    db.commit()
    service.notify_after_run(db, settings, run=run, now=morning + timedelta(hours=11))
    assert len(sent) == 2 and "sources failed" in str(sent[1]) and "backup" not in str(sent[1])
    # the same partial result in the next run (different run number) is not repeated the same day
    run2 = CollectionRun(trigger="scheduled", status="partial", error_summary="1 of 25 news sources failed")
    db.add(run2)
    db.commit()
    service.notify_after_run(db, settings, run=run2, now=morning + timedelta(hours=12))
    assert len(sent) == 2
    # next morning: still old → reported again
    service.notify_after_run(db, settings, now=morning + timedelta(days=1))
    assert len(sent) == 3 and "backup" in str(sent[2])
