"""AT-036 (two-worker part) and the worker process model (spec 3.5, 4.5) [REQ-EXP-004,
REQ-OPS-001, REQ-OPS-010, REQ-CISO-007, CISO N-07].

- Exactly one worker holds ``LOCK_SCHEDULER``; a second one stays a standby that
  only beats its heartbeat, and takes over after the first stops (QA K-06).
- The active worker sweeps before its duties start, ticks, and writes
  ``scheduler_last_tick_at``.
- A lock connection that fails its probe stops every duty and the process
  exits non-zero (3.5), so Docker restarts it.
- The kill switch stays off across a worker restart (ADV-KS-06).
- Step 1 configuration errors exit 78 (4.5 step 1).
"""

from __future__ import annotations

import asyncio
import datetime as dt

import pytest

from conftest import insert_proposal
from reflex.config import load_runtime_paths, load_settings
from reflex.constants import EX_CONFIG
from reflex.worker.main import Worker, main

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-036")]


def _worker(harness, **kw) -> Worker:
    settings = load_settings(harness.environ)
    return Worker(settings, load_runtime_paths(harness.environ),
                  password=harness.db.cluster.app_password, lock_retry_s=0.2,
                  probe_interval_s=0.2, tick_s=0.2, pool_max_size=3, **kw)


async def _until(predicate, timeout: float = 15.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.05)


async def test_one_active_worker_and_a_standby_that_takes_over(worker):
    now = worker.db_now()
    with worker.db.connect("app") as conn:
        run_id, _ = insert_proposal(conn, srcip="203.0.113.80",
                                    created_at=now - dt.timedelta(seconds=1000),
                                    deadline=now - dt.timedelta(seconds=100))
    first, second = _worker(worker), _worker(worker)
    stop1, stop2 = asyncio.Event(), asyncio.Event()
    t1 = asyncio.ensure_future(first.run(stop1))
    await asyncio.wait_for(first.active.wait(), 15)
    t2 = asyncio.ensure_future(second.run(stop2))
    try:
        # The startup sweep expired the overdue approval before any duty started.
        await _until(lambda: worker.query("SELECT state FROM reflex.runs WHERE id = %s",
                                          (run_id,)) == [("expired",)])
        await _until(lambda: worker.setting("scheduler_last_tick_at") is not None)
        await asyncio.sleep(1.0)
        assert not second.active.is_set()  # standby: it never got LOCK_SCHEDULER
        assert len(worker.events("approval_expired")) == 1
        held = worker.query(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted"
            " AND objsubid = 1 AND database = (SELECT oid FROM pg_database"
            " WHERE datname = current_database())")
        assert held == [(2,)]  # LOCK_SCHEDULER and LOCK_TELEGRAM_POLLER, one holder

        stop1.set()
        assert await asyncio.wait_for(t1, 15) == 0
        await asyncio.wait_for(second.active.wait(), 15)  # the standby takes over
    finally:
        stop1.set()
        stop2.set()
        results = await asyncio.wait_for(asyncio.gather(t1, t2, return_exceptions=True), 15)
    assert results == [0, 0]
    assert len(worker.events("approval_expired")) == 1


async def test_lost_lock_connection_stops_the_worker_non_zero(worker):
    w = _worker(worker)
    stop = asyncio.Event()
    task = asyncio.ensure_future(w.run(stop))
    await asyncio.wait_for(w.active.wait(), 15)
    pid = w.locks[0].conn.info.backend_pid
    worker.execute("SELECT pg_terminate_backend(%s)", (pid,))
    code = await asyncio.wait_for(task, 15)
    assert code == 1


async def test_standby_beats_its_heartbeat_only(worker):
    holder = _worker(worker)
    stop_h = asyncio.Event()
    th = asyncio.ensure_future(holder.run(stop_h))
    await asyncio.wait_for(holder.active.wait(), 15)
    standby_env = dict(worker.environ)
    standby_beat = worker.paths.heartbeat_file.with_name("standby-heartbeat")
    standby_env["REFLEX_HEARTBEAT_FILE"] = str(standby_beat)
    standby = Worker(load_settings(standby_env), load_runtime_paths(standby_env),
                     password=worker.db.cluster.app_password, lock_retry_s=0.1,
                     probe_interval_s=0.1, tick_s=0.2, pool_max_size=2)
    stop_s = asyncio.Event()
    ts = asyncio.ensure_future(standby.run(stop_s))
    try:
        await _until(standby_beat.exists)
        assert not standby.active.is_set()
    finally:
        stop_s.set()
        stop_h.set()
        assert await asyncio.wait_for(asyncio.gather(ts, th), 15) == [0, 0]


async def test_kill_switch_stays_off_across_a_worker_restart(worker):
    assert worker.setting("dispatch_enabled") is False
    for _ in range(2):
        w = _worker(worker)
        stop = asyncio.Event()
        task = asyncio.ensure_future(w.run(stop))
        await asyncio.wait_for(w.active.wait(), 15)
        await _until(lambda: worker.setting("scheduler_last_tick_at") is not None)
        stop.set()
        assert await asyncio.wait_for(task, 15) == 0
        assert worker.setting("dispatch_enabled") is False


@pytest.mark.parametrize("env", [
    {"REFLEX_TEST_AGENT_ID": "005"},
    {"REFLEX_TEST_AGENT_NAME": "bad name!"},
], ids=["production-agent", "bad-agent-name"])
def test_configuration_errors_exit_78(monkeypatch, env, tmp_path):
    monkeypatch.setenv("REFLEX_TEST_AGENT_NAME", "reflex-test-01")
    monkeypatch.setenv("REFLEX_SECRETS_DIR", str(tmp_path))
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == EX_CONFIG


def test_unparseable_keyring_exits_78(monkeypatch, tmp_path):
    monkeypatch.setenv("REFLEX_TEST_AGENT_NAME", "reflex-test-01")
    monkeypatch.setenv("REFLEX_SECRETS_DIR", str(tmp_path))
    (tmp_path / "db_app_password").write_text("not-used-in-this-test\n")
    (tmp_path / "dispatch_jwt_key").write_text("x" * 43 + "\n")
    (tmp_path / "rollback_token_keyring").write_text("v1;active=k1;k1=short\n")
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == EX_CONFIG
