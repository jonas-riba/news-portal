import os
import time

from sqlalchemy import select

from app import cli
from app.models import WorkerHeartbeat
from app.worker.main import Worker, wait_for_schema


def test_only_one_worker_becomes_leader(settings, db):
    a, b = Worker(settings), Worker(settings)
    try:
        a.try_become_leader()
        b.try_become_leader()
        assert a.is_leader and not b.is_leader
        assert a.scheduler is not None and a.scheduler.get_job("housekeeping") is not None
        assert b.scheduler is None
        a.heartbeat()
        b.heartbeat()
        rows = {r.worker_id: r.is_leader for r in db.scalars(select(WorkerHeartbeat))}
        assert rows == {a.worker_id: True, b.worker_id: False}
    finally:
        a.resign()
        b.resign()


def test_standby_takes_over_when_leader_stops(settings):
    a, b = Worker(settings), Worker(settings)
    try:
        a.try_become_leader()
        assert a.is_leader
        a.resign()  # e.g. old container stopped during a redeploy
        b.try_become_leader()
        assert b.is_leader
    finally:
        a.resign()
        b.resign()


def test_lost_connection_releases_leadership(settings):
    a, b = Worker(settings), Worker(settings)
    try:
        a.try_become_leader()
        a.leader_conn.invalidate()  # simulate a dropped database connection
        assert a.leader_alive() is False
        a.resign()
        b.try_become_leader()
        assert b.is_leader
    finally:
        a.resign()
        b.resign()


def test_status_reports_online_leader(client, settings):
    from .conftest import login

    w = Worker(settings)
    try:
        w.try_become_leader()
        w.heartbeat()
        login(client)
        worker = client.get("/api/system/status").json()["worker"]
        assert worker["online"] is True and worker["leader"]["worker_id"] == w.worker_id
    finally:
        w.resign()


def test_worker_healthcheck_uses_heartbeat_file(settings):
    hb = settings.worker_heartbeat_file
    hb.unlink(missing_ok=True)
    assert cli.main(["worker-healthy"]) == 1
    hb.touch()
    assert cli.main(["worker-healthy"]) == 0
    stale = time.time() - settings.worker_heartbeat_seconds * 4
    os.utime(hb, (stale, stale))
    assert cli.main(["worker-healthy"]) == 1


def test_schema_wait_returns_when_at_head():
    import threading

    assert wait_for_schema(threading.Event()) is True


def test_worker_run_loop_stops_gracefully(settings, db):
    import threading

    settings.worker_heartbeat_file.unlink(missing_ok=True)
    w = Worker(settings)
    t = threading.Thread(target=w.run)
    t.start()
    deadline = time.time() + 10
    while time.time() < deadline and not settings.worker_heartbeat_file.exists():
        time.sleep(0.1)
    assert w.is_leader
    w.stop.set()
    t.join(15)
    assert not t.is_alive()
    assert not w.is_leader
    assert db.scalar(select(WorkerHeartbeat).where(WorkerHeartbeat.worker_id == w.worker_id)) is None
