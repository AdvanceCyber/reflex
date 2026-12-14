"""Status body and health endpoints (spec 5.8) [REQ-OPS-002, REQ-INTAKE-006,
REQ-INTAKE-007, REQ-OPS-004, REQ-OPS-010, REQ-TG-002].

``/livez`` and ``/healthz`` on the machine app (the operator app mounts the
same router at WP-09), and :mod:`reflex.services.status` against a real
migrated database: the 5.8.2 degraded rule (DB, scheduler tick, integrity,
backup age or failure, the A-23 first-26-hours rule), the 5.8.1 ``telegram``
mapping (A-32) and ``intake_stale`` in frozen database time. AT-005 itself is
an S and V test (WP-21, WP-26); these are its L building blocks.
"""

from __future__ import annotations

import datetime as dt
import json

import pytest

from conftest import load_alert
from reflex.services import status

pytestmark = pytest.mark.anyio


def _set(machine, key: str, value) -> None:
    with machine.db.connect("super") as conn:
        conn.execute(
            "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
            " VALUES (NULL, %s, %s::jsonb, 'test') ON CONFLICT (tenant_id, key)"
            " DO UPDATE SET value = EXCLUDED.value", (key, json.dumps(value)))


def _iso(when: dt.datetime) -> str:
    return when.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _db_now(machine) -> dt.datetime:
    with machine.db.connect("super") as conn:
        return conn.execute("SELECT now()").fetchone()[0]


async def test_livez_and_healthz_ok(machine):
    _set(machine, "scheduler_last_tick_at", _iso(_db_now(machine)))
    live = await machine.client.get("/livez")
    assert (live.status_code, live.json()) == (200, {"status": "live"})
    health = await machine.client.get("/healthz")
    assert (health.status_code, health.json()) == (200, {"status": "ok"})


async def test_livez_down_without_database(machine):
    machine.app.state.health.pool = lambda: None
    live = await machine.client.get("/livez")
    assert (live.status_code, live.json()) == (503, {"status": "down"})
    health = await machine.client.get("/healthz")
    assert (health.status_code, health.json()) == (503, {"status": "degraded"})


async def test_healthz_degraded_conditions(machine):
    now = _db_now(machine)
    fresh = _iso(now)

    async def health() -> int:
        resp = await machine.client.get("/healthz")
        assert set(resp.json()) == {"status"}
        return resp.status_code

    _set(machine, "scheduler_last_tick_at", fresh)
    assert await health() == 200
    # Stale tick (> 60 s).
    _set(machine, "scheduler_last_tick_at", _iso(now - dt.timedelta(seconds=90)))
    assert await health() == 503
    _set(machine, "scheduler_last_tick_at", fresh)
    # Integrity failure.
    _set(machine, "integrity_failed", True)
    assert await health() == 503
    _set(machine, "integrity_failed", False)
    # Backup: last run failed, then a success older than 26 h, then a fresh success.
    _set(machine, "last_backup", {"ok": False, "error": "write failed", "finished_at": fresh})
    assert await health() == 503
    _set(machine, "last_backup", {"ok": True, "finished_at": _iso(now - dt.timedelta(hours=27))})
    assert await health() == 503
    _set(machine, "last_backup", {"ok": True, "finished_at": _iso(now - dt.timedelta(hours=1))})
    assert await health() == 200
    # Never ticked: fine while the service is young, degraded after 60 s of uptime.
    with machine.db.connect("super") as conn:
        conn.execute("DELETE FROM reflex.settings WHERE key = 'scheduler_last_tick_at'")
    assert await health() == 200
    state = machine.app.state.health
    state.started = state.monotonic() - 61
    assert await health() == 503


async def test_backup_counts_from_tenant_zero_until_the_first_backup(machine):
    _set(machine, "scheduler_last_tick_at", _iso(_db_now(machine)))
    assert (await machine.client.get("/healthz")).status_code == 200
    with machine.db.connect("super") as conn:
        conn.execute("UPDATE reflex.tenants SET created_at = now() - interval '27 hours'")
    assert (await machine.client.get("/healthz")).status_code == 503


async def test_operator_status_route_is_not_on_the_machine_port(machine):
    assert (await machine.client.get("/api/v1/status")).status_code == 404


def _collect(machine, **kw):
    with machine.db.connect("app") as conn:
        if "frozen" in kw:
            conn.execute("SELECT set_config('reflex.test_now', %s, false)", (kw["frozen"],))
        return status.collect(conn, test_mode=True,
                              stale_after_s=kw.get("stale_after_s", 86_400))


async def test_status_telegram_mapping(machine):
    def poller(state: str, age_s: int | None) -> None:
        with machine.db.connect("super") as conn:
            conn.execute("UPDATE reflex.telegram_state SET poller_status = %s,"
                         " last_poll_at = CASE WHEN %s::int IS NULL THEN NULL"
                         " ELSE now() - make_interval(secs => %s::int) END",
                         (state, age_s, age_s))

    assert _collect(machine)["telegram"] == "error"  # seeded 'starting'
    poller("ok", 5)
    assert _collect(machine)["telegram"] == "ok"
    poller("ok", 120)
    assert _collect(machine)["telegram"] == "error"
    poller("conflict", 5)
    assert _collect(machine)["telegram"] == "conflict"
    poller("bot_id_mismatch", 5)
    assert _collect(machine)["telegram"] == "bot_id_mismatch"
    _set(machine, "telegram_enabled", False)
    assert _collect(machine)["telegram"] == "disabled"


async def test_status_intake_fields_in_frozen_time(machine):
    body = _collect(machine)
    assert body["last_alert_received_at"] is None and body["intake_stale"] is False
    resp = await machine.post(load_alert("selftest_101470.json"))
    assert resp.status_code == 202
    body = _collect(machine)
    (received_at,) = machine.query("SELECT received_at FROM reflex.alerts")[0]
    assert body["last_alert_received_at"] == _iso(received_at)
    assert body["ledger_head_seq"] == 2
    later = received_at + dt.timedelta(seconds=120)
    assert _collect(machine, frozen=later.isoformat(), stale_after_s=60)["intake_stale"] is True
    assert _collect(machine, frozen=later.isoformat(), stale_after_s=600)["intake_stale"] is False
    assert _collect(machine, frozen=later.isoformat())["generated_at"] == _iso(later)


async def test_status_backup_and_verify_fields(machine):
    now = _db_now(machine)
    verify = {"ok": True, "entries_checked": 3, "head_seq": 3, "first_break_seq": None,
              "expected_hash": None, "actual_hash": None,
              "verified_at": "2026-12-13T03:00:04.551002Z", "trigger": "daily"}
    _set(machine, "last_verify", verify)
    _set(machine, "last_backup", {"ok": True, "finished_at": _iso(now)})
    _set(machine, "test_agent_gate", {"failed": True, "alert_id": None, "detected_at": None,
                                      "baseline_received_at": None, "baseline_alert_id": None})
    body = _collect(machine)
    assert body["last_verify"] == verify
    assert body["last_backup_at"] == _iso(now)
    assert body["test_agent_gate_failed"] is True
    _set(machine, "last_backup", {"ok": False, "finished_at": _iso(now), "error": "x"})
    assert _collect(machine)["last_backup_at"] is None


def test_status_unreachable_when_no_connection():
    body = status.collect(None, test_mode=False, stale_after_s=60)
    assert body["db"] == "unreachable"
    assert list(body) == list(status.STATUS_FIELDS)
    assert all(body[k] is None for k in status.STATUS_FIELDS if k not in ("db", "generated_at"))


def test_degraded_reasons_pure():
    now = dt.datetime(2026, 12, 13, 9, 0, tzinfo=dt.UTC)
    base = {"scheduler_last_tick_at": _iso(now), "integrity_failed": False,
            "last_backup": {"ok": True, "finished_at": _iso(now - dt.timedelta(hours=25))}}
    snap = status.Snapshot(now=now, last_alert_received_at=None,
                           tenant_zero_created_at=now - dt.timedelta(days=30),
                           ledger_head_seq=0, poller_status="ok", last_poll_at=now,
                           settings=base)
    assert status.degraded_reasons(snap, uptime_s=1000) == []
    snap2 = status.Snapshot(**{**snap.__dict__, "settings": {**base, "last_backup": None}})
    assert status.degraded_reasons(snap2, uptime_s=1000) == ["backup_stale"]
    snap3 = status.Snapshot(**{**snap.__dict__, "settings": {**base, "integrity_failed": True,
                                                             "scheduler_last_tick_at": None}})
    assert status.degraded_reasons(snap3, uptime_s=10) == ["integrity_failed"]
    assert status.degraded_reasons(snap3, uptime_s=61) == ["scheduler_never_ticked",
                                                           "integrity_failed"]
