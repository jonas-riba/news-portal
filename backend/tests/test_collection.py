"""Ingest, dedup, seeding and collection runs (with mocked HTTP)."""

from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from sqlalchemy import func, select

from app.collection.runner import RunAlreadyActive, enqueue_run, process_queue
from app.collectors.base import CollectedItem
from app.collectors.http import Fetcher
from app.models import AppSetting, Article, CollectionRun, CollectionRunStep, Source
from app.models.base import utcnow
from app.news.ingest import ingest_items
from app.news.sources import SEEDED_KEYS_SETTING, seed_sources

FIX = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).resolve().parents[2]


def _source(db, key="blog", kind="rss", url="https://example.com/feed", **kw):
    s = Source(key=key, name=key.title(), kind=kind, url=url, default_categories=kw.pop("cats", []), **kw)
    db.add(s)
    db.commit()
    return s


def _item(n, title=None, url=None, days_ago=1, tags=None, body="Admins can configure this policy in Intune."):
    return CollectedItem(
        external_id=f"id-{n}",
        title=title or f"Feature number {n} for Microsoft Intune",
        url=url or f"https://example.com/post-{n}",
        published_at=utcnow() - timedelta(days=days_ago),
        content_html=f"<p>{body}</p>",
        tags=tags or [],
    )


def test_ingest_new_update_and_unchanged(db):
    s = _source(db, cats=["intune"])
    c = ingest_items(db, s, [_item(1), _item(2)])
    db.commit()
    assert (c.new, c.updated) == (2, 0)
    changed = _item(1, body="Now generally available. Admins should act.")
    c2 = ingest_items(db, s, [changed, _item(2)])
    db.commit()
    assert (c2.new, c2.updated) == (0, 1)
    a = db.scalar(select(Article).where(Article.external_id == "id-1"))
    assert a.content_changed_at is not None and "generally available" in a.summary


def test_dedup_by_canonical_url_across_sources(db):
    a, b = _source(db, "a"), _source(db, "b")
    ingest_items(db, a, [_item(1, url="https://example.com/post?utm_source=x")])
    c = ingest_items(db, b, [_item(9, url="https://EXAMPLE.com/post")])
    db.commit()
    assert c.duplicate == 1 and db.scalar(select(func.count()).select_from(Article)) == 1
    assert db.scalar(select(Article)).also_seen_in == [{"source": "b", "url": "https://EXAMPLE.com/post"}]


def test_dedup_by_normalized_title_within_window(db):
    a, b = _source(db, "a"), _source(db, "b")
    ingest_items(db, a, [_item(1, title="What’s new in Microsoft Intune: December")])
    c = ingest_items(
        db, b, [_item(2, title="What's New in Microsoft Intune - December", url="https://other.example/x")]
    )
    db.commit()
    assert c.duplicate == 1
    old = ingest_items(
        db, b, [_item(3, title="What's New in Microsoft Intune - December", url="https://other.example/y", days_ago=60)]
    )
    assert old.new == 1  # same title, months apart → a different story


def test_max_age_and_out_of_scope_tags_are_skipped(db):
    s = _source(db, fetch_config={"max_age_days": 30, "skip_tag_prefixes": ["Dynamics 365"]})
    items = [
        _item(1, days_ago=90),
        _item(2, tags=["Dynamics 365 Commerce", "Web", "Preview"]),
        _item(3, tags=["Dynamics 365 Sales", "Microsoft Teams"]),  # mixed → kept
    ]
    c = ingest_items(db, s, items)
    assert (c.skipped, c.new) == (2, 1)


def test_seed_sources_once(db):
    added = seed_sources(db, ROOT / "config" / "sources.yaml")
    assert {"intune-blog", "teams-blog", "security-blog", "m365-roadmap", "intune-whats-new"} <= set(added)
    assert {"hibp-breaches", "ransomware-live", "bleepingcomputer"} <= set(added)
    assert db.scalar(select(Source).where(Source.key == "hibp-breaches")).section == "incidents"
    roadmap = db.scalar(select(Source).where(Source.key == "m365-roadmap"))
    db.delete(roadmap)
    db.commit()
    assert seed_sources(db, ROOT / "config" / "sources.yaml") == []  # deleted seeds stay deleted
    assert len(db.get(AppSetting, SEEDED_KEYS_SETTING).value) == len(added)


# --- runs --------------------------------------------------------------------------------------


def fake_fetcher(routes: dict[str, httpx.Response]):
    def handler(req: httpx.Request) -> httpx.Response:
        for prefix, resp in routes.items():
            if str(req.url).startswith(prefix):
                return resp
        return httpx.Response(404)

    def factory(**kw):
        kw.update(min_interval=0, max_attempts=2)
        return Fetcher(transport=httpx.MockTransport(handler), sleep=lambda s: None, **kw)

    return factory


def test_enqueue_refuses_second_active_run(db):
    enqueue_run(db, "manual")
    with pytest.raises(RunAlreadyActive):
        enqueue_run(db, "scheduled")


def test_run_collects_all_sources_with_failure_isolation(db):
    _source(db, "roadmap", url="https://feeds.example/roadmap", fetch_config={"max_age_days": 100000})
    _source(db, "broken", url="https://feeds.example/broken")
    _source(
        db,
        "learn",
        kind="learn_whatsnew",
        url="https://learn.example/intune/whats-new",
        cats=["intune"],
        fetch_config={"max_age_days": 100000},
    )
    routes = {
        "https://feeds.example/roadmap": httpx.Response(200, content=(FIX / "m365_roadmap_sample.xml").read_bytes()),
        "https://feeds.example/broken": httpx.Response(500),
        "https://learn.example/": httpx.Response(200, content=(FIX / "intune_whats_new_sample.html").read_bytes()),
    }
    run = enqueue_run(db, "manual")
    assert process_queue(fake_fetcher(routes)) == 1
    db.expire_all()
    run = db.get(CollectionRun, run.id)
    assert run.status == "partial" and run.finished_at is not None
    assert run.stats["news"]["sources"] == 3 and run.stats["news"]["failed_sources"] == 1
    steps = {s.target: s for s in db.scalars(select(CollectionRunStep).where(CollectionRunStep.run_id == run.id))}
    assert steps["broken"].status == "failed" and "500" in steps["broken"].error
    assert steps["roadmap"].status == "succeeded" and steps["roadmap"].items_new == 6
    assert steps["learn"].items_new >= 10
    broken = db.scalar(select(Source).where(Source.key == "broken"))
    assert broken.last_error and broken.last_success_at is None


def test_second_run_uses_conditional_get(db):
    _source(db, "roadmap", url="https://feeds.example/roadmap", fetch_config={"max_age_days": 100000})
    body = (FIX / "m365_roadmap_sample.xml").read_bytes()
    seen_headers = []

    def handler(req):
        if not str(req.url).startswith("https://feeds.example/roadmap"):
            return httpx.Response(404)  # vulnerability sources are not under test here
        seen_headers.append(req.headers.get("if-none-match"))
        if req.headers.get("if-none-match") == '"abc"':
            return httpx.Response(304)
        return httpx.Response(200, content=body, headers={"etag": '"abc"'})

    def factory(**kw):
        kw.update(min_interval=0, max_attempts=1)
        return Fetcher(transport=httpx.MockTransport(handler), sleep=lambda s: None, **kw)

    enqueue_run(db, "manual")
    process_queue(factory)
    enqueue_run(db, "manual")
    process_queue(factory)
    assert seen_headers == [None, '"abc"']
    assert db.scalar(select(func.count()).select_from(Article)) == 6


def test_interrupted_runs_are_recovered(db):
    db.add(CollectionRun(trigger="manual", status="running", started_at=utcnow() - timedelta(hours=1)))
    db.commit()
    process_queue(fake_fetcher({}))
    db.expire_all()
    assert db.scalar(select(CollectionRun)).status == "interrupted"


def test_queue_is_not_processed_while_another_process_holds_the_run_lock(db):
    from app.db import LOCK_COLLECTION_RUN, get_lock_engine, try_advisory_lock

    _source(db)
    enqueue_run(db, "manual")
    with get_lock_engine().connect() as other:
        assert try_advisory_lock(other, LOCK_COLLECTION_RUN)
        assert process_queue(fake_fetcher({})) == 0
    db.expire_all()
    assert db.scalar(select(CollectionRun)).status == "queued"


def test_catch_up_after_missed_scheduled_run(db):
    from datetime import UTC, datetime

    from app.collection.runner import catch_up_if_missed

    now = datetime(2026, 12, 8, 6, 20, tzinfo=UTC)  # 07:20 in Zurich: today's 06:00 run was missed
    run = catch_up_if_missed(db, [(6, 0)], "Europe/Zurich", now=now)
    assert run is not None and run.trigger == "catch-up"
    assert catch_up_if_missed(db, [(6, 0)], "Europe/Zurich", now=now) is None  # only once


def test_no_catch_up_when_a_run_happened_after_the_schedule(db):
    from datetime import UTC, datetime

    from app.collection.runner import catch_up_if_missed

    db.add(CollectionRun(trigger="manual", status="succeeded", queued_at=datetime(2026, 12, 8, 5, 30, tzinfo=UTC)))
    db.commit()
    assert catch_up_if_missed(db, [(6, 0)], "Europe/Zurich", now=datetime(2026, 12, 8, 9, 0, tzinfo=UTC)) is None
    # Before today's 06:00 the reference is yesterday's 06:00 — the 06:30 Zurich manual run covers today only.
    assert catch_up_if_missed(db, [(6, 0)], "Europe/Zurich", now=datetime(2026, 12, 8, 4, 0, tzinfo=UTC)) is None
