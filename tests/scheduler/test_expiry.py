"""AT-036 (WP-10 tick and two-worker part): approval expiry T4 by the scheduler tick and the
startup sweep (spec 4.2, 4.3, 4.5, 12.5.1) [REQ-EXP-001, REQ-EXP-003, REQ-EXP-004,
REQ-OPS-010].

Covered here: an overdue approval expires within one tick with one
``approval_expired`` and the card edit; the startup sweep expires approvals
that went overdue while the worker was down (REQ-EXP-003); two workers racing
the same tick write one expiry and one ledger entry each (QA K-06; the lock
half, one worker holding ``LOCK_SCHEDULER``, and ADV-KS-06 are in
``test_worker.py``); a ledger append failure takes the 12.5.1 path and the
expiry commits after repair. WP-17 (marker ``wp17``): an old-card press after a
restart is refused ``expired``, and a tap with the genuine pre-expiry text more
than 30 s after the expiry edit is refused ``expired`` through rule 3a with no
``card_stale``, no ``card_mismatch`` and no notice (QA ADV-TG-11). Those
callback queries are synthetic, built by the test from the text Reflex sent and
served by the mocked Bot API (D-014). The nonce sweeps are WP-14's, in
``tests/dispatch/test_dispatch.py``.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging

import pytest

from conftest import insert_proposal
from p1_support import GLOBAL_V4, assert_unseeded
from reflex.constants import TENANT_ZERO_ID
from reflex.ledger.append import append_events
from reflex.ledger.events import Event
from reflex.ledger.verify import verify_chain
from reflex.services.status import parse_timestamp
from reflex.services.sweep import run_startup_sweep
from reflex.telegram.poller import TelegramSubsystem
from reflex.worker.scheduler import Scheduler
from telegram_support import FakeClock, TgHarness, build

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-036")]

CARD = (
    "Reflex | ACTION: block 203.0.113.50 on reflex-test-01 (013) for 1h 00m, auto-unblock at"
    " dispatch + 1h 00m\n"
    "Status: pending approval\n"
    "Rule 101470 (level 12), agent reflex-test-01 (013)\n"
    "Other pending approvals: 0\n"
    "Deadline: 2026-12-13 10:15:00 UTC (15 min)\n"
    "Alert text (unverified): Reflex self-test\n"
    "ACTION: block 203.0.113.50 on reflex-test-01 (013) for 1h 00m"
)


def seed_entry(harness) -> None:
    """One honest ``config_changed`` entry appended as ``reflex_app``."""
    with harness.db.connect("app") as conn, conn.transaction():
        append_events(conn, Event(event_type="config_changed", tenant_id=TENANT_ZERO_ID,
                                  actor_type="cli", actor_id="cli:test",
                                  payload={"setting": "s", "old": "0", "new": "1",
                                           "note": "seed"}))


def set_head(harness, select: str) -> None:
    """Rewrite ``ledger_head`` as the superuser with triggers off (the 12.5.1 tamper/repair)."""
    with harness.db.connect("super") as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute("UPDATE reflex.ledger_head SET (seq, hash) = (" + select + ")")


def _proposal(harness, srcip: str, *, deadline_in_s: float, card: bool = False):
    now = harness.db_now()
    deadline = now + dt.timedelta(seconds=deadline_in_s)
    with harness.db.connect("app") as conn:
        return insert_proposal(conn, srcip=srcip, created_at=deadline - dt.timedelta(seconds=900),
                               deadline=deadline, card_text=CARD if card else None), deadline


async def test_overdue_approval_expires_within_one_tick(worker):
    (run_id, approval_id), deadline = _proposal(worker, "203.0.113.50", deadline_in_s=60,
                                                card=True)
    await worker.freeze(deadline + dt.timedelta(seconds=1))
    result = await Scheduler(worker.ctx).tick()
    assert result.failed == []
    assert "expire_approvals" in result.ran

    assert worker.query("SELECT state FROM reflex.runs WHERE id = %s", (run_id,)) == [("expired",)]
    (status, decided_at), = worker.query(
        "SELECT status, decided_at FROM reflex.approvals WHERE id = %s", (approval_id,))
    assert status == "expired" and decided_at == deadline + dt.timedelta(seconds=1)
    (event,) = worker.events("approval_expired")
    _seq, _type, actor_type, actor_id, subject, payload = event
    assert (actor_type, actor_id) == ("system", "system:scheduler")
    assert subject == {"run_id": run_id, "approval_id": approval_id}
    assert payload == {"deadline": deadline.astimezone(dt.UTC).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"), "action": "none"}

    # The card edit: expired status line, no deadline line, no buttons, priority 0 (6.6, 6.7).
    (text, buttons, version, priority), = worker.query(
        "SELECT desired_text, desired_buttons, desired_version, priority"
        " FROM reflex.telegram_messages WHERE run_id = %s AND kind = 'card'", (run_id,))
    assert "Status: Expired: no action taken." in text
    assert "Deadline:" not in text and "Status: pending approval" not in text
    assert text.splitlines()[0] == CARD.splitlines()[0]
    assert text.splitlines()[-1] == CARD.splitlines()[-1]
    assert (buttons, version, priority) == ([], 2, 0)

    # The tick records itself as a JSON timestamp string and touches the heartbeat.
    tick = worker.setting("scheduler_last_tick_at")
    assert isinstance(tick, str) and parse_timestamp(tick) == deadline + dt.timedelta(seconds=1)
    assert worker.paths.heartbeat_file.exists()

    # A second tick changes nothing.
    await Scheduler(worker.ctx).tick()
    assert len(worker.events("approval_expired")) == 1


async def test_pending_approval_before_deadline_is_untouched(worker):
    (run_id, _), deadline = _proposal(worker, "203.0.113.51", deadline_in_s=60)
    await worker.freeze(deadline - dt.timedelta(microseconds=1))
    await Scheduler(worker.ctx).tick()
    assert worker.query("SELECT state FROM reflex.runs WHERE id = %s", (run_id,)) == [
        ("proposed",)]
    assert worker.events("approval_expired") == []
    await worker.freeze(deadline)  # deadline <= now(): due exactly at the deadline
    await Scheduler(worker.ctx).tick()
    assert len(worker.events("approval_expired")) == 1


async def test_startup_sweep_expires_approvals_overdue_across_a_restart(worker):
    # The deadline passed while no worker ran (REQ-EXP-003): the sweep handles it first.
    (run_id, _), deadline = _proposal(worker, "203.0.113.52", deadline_in_s=-120)
    results = await run_startup_sweep(worker.ctx)
    assert results == {"expire_approvals": True}
    assert worker.query("SELECT state FROM reflex.runs WHERE id = %s", (run_id,)) == [
        ("expired",)]
    assert len(worker.events("approval_expired")) == 1


async def test_two_workers_racing_the_same_tick_write_one_expiry_each(make_worker):
    first = await make_worker(pool_size=3)
    second = await make_worker(pool_size=3)
    runs = []
    for i in range(6):
        (run_id, _), deadline = _proposal(first, f"203.0.113.{60 + i}", deadline_in_s=-5)
        runs.append(run_id)
    for _ in range(3):
        await asyncio.gather(Scheduler(first.ctx).tick(), Scheduler(second.ctx).tick())
    events = first.events("approval_expired")
    assert sorted(e[4]["run_id"] for e in events) == sorted(runs)
    assert first.query("SELECT count(*) FROM reflex.runs WHERE state = 'expired'") == [(6,)]
    with first.db.connect("app") as conn:
        assert verify_chain(conn).ok


async def test_sweep_ignores_unknown_and_rejects_foreign_items(worker):
    with pytest.raises(ValueError):
        await run_startup_sweep(worker.ctx, {"not_an_item": lambda ctx: None})
    with pytest.raises(ValueError):
        Scheduler(worker.ctx, {"not_a_step": lambda ctx: None})


async def test_append_failure_takes_the_12_5_1_path_and_expiry_commits_after_repair(worker):
    (run_id, _), deadline = _proposal(worker, "203.0.113.53", deadline_in_s=-5)
    seed_entry(worker)
    # A database superuser lowers ledger_head: the next append collides with seq 1 (12.5.1).
    set_head(worker, "SELECT 0, decode(repeat('00', 32), 'hex')")

    result = await Scheduler(worker.ctx).tick()
    assert "expire_approvals" in result.ran
    assert worker.query("SELECT state FROM reflex.runs WHERE id = %s", (run_id,)) == [
        ("proposed",)]
    assert worker.setting("integrity_failed") is True
    assert worker.setting("dispatch_enabled") is False
    last = worker.setting("last_verify")
    assert last["trigger"] == "append_failure" and last["ok"] is False
    assert last["sqlstate"] == "23505"
    assert worker.notices() == [
        "Reflex notice: LEDGER APPEND FAILED (23505). Act kill switch engaged; Reflex cannot"
        " record unblocks until repaired."]

    # Every tick retries; the flags and the notice are not repeated.
    await Scheduler(worker.ctx).tick()
    assert len(worker.notices()) == 1

    # Repair: ledger_head restored from the newest row; the next tick commits the expiry.
    set_head(worker, "SELECT seq, hash FROM reflex.ledger ORDER BY seq DESC LIMIT 1")
    await Scheduler(worker.ctx).tick()
    assert worker.query("SELECT state FROM reflex.runs WHERE id = %s", (run_id,)) == [
        ("expired",)]
    assert len(worker.events("approval_expired")) == 1
    with worker.db.connect("app") as conn:
        assert verify_chain(conn).ok
    # Repair does not lift the kill switch: integrity clear and dispatch enable are separate.
    assert worker.setting("dispatch_enabled") is False
    assert json.dumps(worker.setting("integrity_failed")) == "true"


# ---------------------------------------------------------------------------
# WP-17: the Telegram channel after T4 (spec 6.5 rule 3a, A-43, A-53; QA ADV-TG-11)
# ---------------------------------------------------------------------------

EXPIRED_ANSWER = "Expired: no action taken."
TG_A, TG_B = GLOBAL_V4[110:112]


@pytest.fixture
async def tg(make_machine, make_worker):
    assert_unseeded(TG_A, TG_B)
    h = await build(make_machine, make_worker)
    yield h
    await h.sub.aclose()


def _escalations(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records
            if "card_mismatch" in r.getMessage() or "card_stale" in r.getMessage()]


def _telegram_refusals(h) -> list[tuple[str, str, str]]:
    return [(p["decision"], p["reason"], p["channel"]) for p in h.refusals()]


async def _restart(h: TgHarness) -> TgHarness:
    """Stop the Telegram subsystem and start a fresh one on the same database and mock."""
    await h.sub.aclose()
    sub = TelegramSubsystem(h.mock.token, h.sub.ring, password="unused",
                            transport=h.mock.transport(),
                            sync_connect=lambda: h.worker.db.connect("app"))
    fresh = TgHarness(machine=h.machine, worker=h.worker, mock=h.mock, sub=sub,
                      clock=FakeClock())
    await fresh.start()
    return fresh


@pytest.mark.wp17
async def test_old_card_press_after_a_restart_is_refused_expired(tg, caplog):
    caplog.set_level(logging.INFO)
    run_id = await tg.proposal(TG_A)
    await tg.drain()
    seen = tg.message_of(run_id)  # the card as Telegram shows it before the deadline
    deadline = tg.query("SELECT deadline FROM reflex.approvals WHERE run_id = %s",
                        (run_id,))[0][0]

    # The worker is down across the deadline; the startup sweep expires the run (T4).
    await tg.worker.freeze(deadline + dt.timedelta(minutes=5))
    assert (await run_startup_sweep(tg.worker.ctx))["expire_approvals"] is True
    h = await _restart(tg)
    try:
        assert h.run_state(run_id) == "expired"
        # The press arrives before the queued expiry edit is sent.
        assert await h.tap(run_id, "a", message=seen) == EXPIRED_ANSWER
        await h.drain()
        assert h.card_row(run_id)["buttons"] == []
        # And again after the edit went out: the pre-expiry text is in history (rule 3a).
        assert await h.tap(run_id, "d", message=seen) == EXPIRED_ANSWER
        assert _telegram_refusals(h) == [("approve", "expired", "telegram"),
                                         ("deny", "expired", "telegram")]
        assert h.run_state(run_id) == "expired"
        assert h.ledger("decision_accepted") == []
        assert len(h.ledger("approval_expired")) == 1
        assert h.mismatch_notices() == [] and _escalations(caplog) == []
    finally:
        await h.sub.aclose()


@pytest.mark.wp17
async def test_pre_expiry_text_more_than_30_s_after_the_edit_is_expired_not_stale(tg, caplog):
    caplog.set_level(logging.INFO)
    run_id = await tg.proposal(TG_B)
    await tg.drain()
    seen = tg.message_of(run_id)
    deadline = tg.query("SELECT deadline FROM reflex.approvals WHERE run_id = %s",
                        (run_id,))[0][0]
    await tg.worker.freeze(deadline + dt.timedelta(seconds=1))
    result = await Scheduler(tg.worker.ctx).tick()
    assert "expire_approvals" in result.ran and result.failed == []
    assert [r.method for r in await tg.drain()] == ["editMessageText"]
    row = tg.card_row(run_id)
    assert row["sent_version"] == row["desired_version"] == 2 and row["buttons"] == []
    edited_at = parse_timestamp(row["text_hashes"][-1]["at"])

    # A synthetic callback carrying the genuine pre-expiry text, 31 s after the edit.
    await tg.worker.freeze(edited_at + dt.timedelta(seconds=31))
    assert await tg.tap(run_id, "a", message=seen) == EXPIRED_ANSWER
    assert _telegram_refusals(tg) == [("approve", "expired", "telegram")]
    assert tg.decisions(run_id)[0][:4] == ("approve", "refused", "expired", "telegram")
    assert tg.mismatch_notices() == [] and _escalations(caplog) == []
    assert tg.run_state(run_id) == "expired"
