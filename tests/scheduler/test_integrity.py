"""12.5.1 detect-and-flag across processes (spec 12.5, 12.5.1) [REQ-LED-003, REQ-OPS-010,
REQ-DSP-005].

The machine answers 500 on a ledger append failure and signals the worker with
``NOTIFY reflex_integrity``; the worker's listener runs the 12.5 steps in a
separate transaction with no ledger entry: ``integrity_failed = true``,
``dispatch_enabled = false`` (``updated_by 'system:integrity'``),
``last_verify.trigger "append_failure"`` and one "LEDGER APPEND FAILED" notice.
"""

from __future__ import annotations

import asyncio

import pytest

from conftest import load_alert
from reflex.constants import TENANT_ZERO_ID
from reflex.ledger.append import append_events
from reflex.ledger.events import Event
from reflex.worker.main import integrity_listener

pytestmark = pytest.mark.anyio


async def _wait_for(predicate, timeout: float = 15.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() > deadline:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.05)


async def test_machine_append_failure_reaches_the_worker(worker, machine):
    worker.set_setting("dispatch_enabled", True)
    stop = asyncio.Event()
    listener = asyncio.ensure_future(
        integrity_listener(worker.ctx, stop, password=worker.db.cluster.app_password))
    await asyncio.sleep(0.3)  # LISTEN is in place
    try:
        # A superuser lowers ledger_head.seq below the chain: the next insert collides.
        with worker.db.connect("app") as conn, conn.transaction():
            append_events(conn, Event(event_type="config_changed", tenant_id=TENANT_ZERO_ID,
                                      actor_type="cli", actor_id="cli:test",
                                      payload={"setting": "s", "old": "0", "new": "1",
                                               "note": "seed"}))
        with worker.db.connect("super") as conn:
            conn.execute("SET session_replication_role = replica")
            conn.execute("UPDATE reflex.ledger_head SET seq = 0")
        alert = load_alert("selftest_101470.json")
        response = await machine.post(alert)
        assert response.status_code == 500
        assert machine.counts()["alerts"] == 0  # rolled back in full (REQ-LED-003)
        await _wait_for(lambda: worker.setting("integrity_failed") is True)
    finally:
        stop.set()
        await asyncio.wait_for(listener, 10)
    assert worker.setting("dispatch_enabled") is False
    last = worker.setting("last_verify")
    assert last["trigger"] == "append_failure" and last["ok"] is False
    assert last["sqlstate"] == "23505" and last["head_seq"] == 0
    assert worker.notices() == [
        "Reflex notice: LEDGER APPEND FAILED (23505). Act kill switch engaged; Reflex cannot"
        " record unblocks until repaired."]
    assert worker.query("SELECT DISTINCT updated_by FROM reflex.settings"
                        " WHERE key IN ('integrity_failed', 'dispatch_enabled')"
                        ) == [("system:integrity",)]
    assert [e[1] for e in worker.events()] == ["config_changed"]  # nothing ledgered


async def test_malformed_notify_payload_still_flags(worker):
    stop = asyncio.Event()
    listener = asyncio.ensure_future(
        integrity_listener(worker.ctx, stop, password=worker.db.cluster.app_password))
    await asyncio.sleep(0.3)
    try:
        worker.execute("SELECT pg_notify('reflex_integrity', 'not json')")
        await _wait_for(lambda: worker.setting("integrity_failed") is True)
    finally:
        stop.set()
        await asyncio.wait_for(listener, 10)
    assert worker.setting("last_verify")["sqlstate"] == "unknown"
    assert len(worker.notices()) == 1
