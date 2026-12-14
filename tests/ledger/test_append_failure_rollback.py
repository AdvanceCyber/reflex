"""AT-051 (unit part of the 12.5.1 step 5 case): a Roll back request while ledger appends fail
is answered "Not recorded" on Telegram and the page, changes nothing and is not retried
(spec 12.5.1 steps 2 and 5; scratch case ``at051-append``, 13.3) [REQ-LED-003, REQ-RB-002,
REQ-OPS-010].

A database superuser lowers ``ledger_head`` (the 12.5.1 attacker), so every append collides.
"""

from __future__ import annotations

import pytest

from approvals_support import build as build_page
from p1_support import GLOBAL_V4, assert_unseeded
from reflex.services import rollback

pytestmark = [pytest.mark.anyio, pytest.mark.wp17, pytest.mark.at("AT-051")]

A, B, C = GLOBAL_V4[110:113]
NOT_RECORDED = ("Not recorded: ledger failure. The block ends at 2099-01-01 00:00:00 UTC, or"
                ' remove it by hand (runbook "Manual unblock under ledger append failure").')


@pytest.fixture
async def both(make_machine, make_operator, make_worker):
    from telegram_support import build as build_telegram

    assert_unseeded(A, B, C)
    ap = await build_page(make_machine, make_operator, operator_pool=4)
    tg = await build_telegram(make_machine, make_worker, pool_size=6)
    yield ap, tg
    await tg.sub.aclose()


def lower_head(tg) -> None:
    """One honest entry, then the superuser lowers ``ledger_head.seq`` by one (triggers off)."""
    from reflex.constants import TENANT_ZERO_ID
    from reflex.ledger.append import append_events
    from reflex.ledger.events import Event

    with tg.worker.db.connect("app") as conn, conn.transaction():
        append_events(conn, Event(event_type="config_changed", tenant_id=TENANT_ZERO_ID,
                                  actor_type="cli", actor_id="cli:test",
                                  payload={"setting": "s", "old": "0", "new": "1",
                                           "note": "seed"}))
    with tg.worker.db.connect("super") as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute("UPDATE reflex.ledger_head SET seq = seq - 1")


def test_not_recorded_text_formats_the_block_end_in_utc():
    import datetime as dt

    when = dt.datetime(2026, 12, 14, 3, 4, 5, tzinfo=dt.timezone(dt.timedelta(hours=2)))
    assert rollback.not_recorded_text(when) == (
        "Not recorded: ledger failure. The block ends at 2026-12-14 01:04:05 UTC, or remove it"
        ' by hand (runbook "Manual unblock under ledger append failure").')
    assert "The block ends at its expiry," in rollback.not_recorded_text(None)


async def test_telegram_rollback_tap_is_answered_not_recorded_and_consumed(both):
    _ap, tg = both
    run_id = await tg.block_run(A)
    await tg.drain()
    seen = tg.message_of(run_id)
    lower_head(tg)

    assert await tg.tap(run_id, "r", message=seen) == NOT_RECORDED
    assert tg.run_state(run_id) == "active"
    assert tg.ledger("rollback_requested") == []
    assert tg.state()["offset"] == tg.mock.next_update_id + 1  # consumed: not re-fetched
    assert tg.worker.setting("integrity_failed") is True
    assert tg.worker.setting("dispatch_enabled") is False
    assert tg.worker.setting("last_verify")["trigger"] == "append_failure"
    answers = len(tg.mock.answers())
    await tg.poller.step()
    assert len(tg.mock.answers()) == answers  # exactly one answer, never repeated


async def test_telegram_approve_tap_while_appends_fail_stays_uncommitted(both):
    _ap, tg = both
    run_id = await tg.proposal(B)
    await tg.drain()
    lower_head(tg)
    offset = tg.state()["offset"]
    assert await tg.tap(run_id, "a") is None  # deny over act: no answer, retried later
    assert tg.run_state(run_id) == "proposed"
    assert tg.state()["offset"] == offset


async def test_page_rollback_while_appends_fail_is_503_not_recorded(both):
    ap, tg = both
    run_id = await tg.block_run(C)
    ap.approver("alice")
    client, token = await ap.signed_in("alice")
    lower_head(tg)

    response = await client.post(f"/runs/{run_id}/rollback", data={"csrf_token": token})
    assert response.status_code == 503
    assert ("Not recorded: ledger failure. The block ends at 2099-01-01 00:00:00 UTC, or remove"
            " it by hand") in response.text
    assert "Manual unblock under ledger append failure" in response.text
    assert ap.query("SELECT state FROM reflex.runs WHERE id = %s", (run_id,)) == [("active",)]
    assert ap.ledger("rollback_requested") == []
