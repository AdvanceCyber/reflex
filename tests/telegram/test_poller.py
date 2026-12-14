"""AT-037 (poller part): long-poll consumption, classification, offsets, answers, the
watchdog route (spec 6.3, 6.4; erratum E-04; QA ADV-TG-20, -22, -26) [REQ-TG-002,
REQ-TG-003, REQ-TG-004, REQ-TG-011].

Every Bot API call goes to ``mocks/telegram_api.py``; proposals come from the real
intake and T1 path.
"""

from __future__ import annotations

import logging

import pytest

from p1_support import GLOBAL_V4, assert_unseeded
from reflex.telegram import callbacks, cards
from reflex.watchdog import tokens
from telegram_support import APPROVER_TG, OTHER_TG, build

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-037")]

A, B, C = GLOBAL_V4[40:43]


@pytest.fixture
async def tg(make_machine, make_worker):
    assert_unseeded(A, B, C)
    h = await build(make_machine, make_worker)
    yield h
    await h.sub.aclose()


async def test_approve_tap_end_to_end_with_one_answer(tg):
    run_id = await tg.proposal(A)
    sent = await tg.drain()
    assert [r.method for r in sent] == ["sendMessage"]
    text = await tg.tap(run_id, "a")
    assert text == "Approved. Dispatching."
    assert tg.run_state(run_id) == "approved"
    (decision, outcome, reason, channel, tg_user, approver, ident, update_id), = \
        tg.decisions(run_id)
    assert (decision, outcome, reason, channel) == ("approve", "accepted", None, "telegram")
    assert (tg_user, ident) == (APPROVER_TG, str(APPROVER_TG)) and approver is not None
    assert update_id == tg.mock.next_update_id
    (_s, _t, actor_type, actor_id, _subj, payload), = tg.ledger("decision_accepted")
    assert (actor_type, actor_id) == ("approver", f"telegram:{APPROVER_TG}")
    assert payload["channel"] == "telegram" and payload["telegram_user_id"] == str(APPROVER_TG)
    assert len(tg.mock.answers()) == 1
    answer = tg.mock.answers()[0]
    assert answer["show_alert"] is False and set(answer) == {"callback_query_id", "text",
                                                            "show_alert"}
    assert tg.state()["offset"] == tg.mock.next_update_id + 1
    card = tg.card_row(run_id)
    assert (card["priority"], card["buttons"]) == (0, [])
    await tg.drain()
    edit = tg.mock.method_calls("editMessageText")[-1].payload
    assert edit["reply_markup"] == {"inline_keyboard": []}
    assert "APPROVED by Alex" in edit["text"]


async def test_deny_tap(tg):
    run_id = await tg.proposal(A)
    await tg.drain()
    assert await tg.tap(run_id, "d") == "Denied."
    assert tg.run_state(run_id) == "denied"
    assert "Denied by Alex" in tg.card_row(run_id)["text"]


async def test_callback_data_is_at_most_64_bytes_and_in_the_grammar(tg):
    run_id = await tg.proposal(A)
    await tg.drain()
    markup = tg.mock.method_calls("sendMessage")[0].payload["reply_markup"]
    (row,) = markup["inline_keyboard"]
    assert [b["text"] for b in row] == ["Approve", "Deny"]
    for button in row:
        data = button["callback_data"]
        assert len(data.encode()) == 28 <= 64
        assert callbacks.GRAMMAR.fullmatch(data)
        assert callbacks.parse(data).run_id.hex == run_id.replace("-", "")
    assert row[0]["callback_data"] == f"rfx:a:{cards.button_ref(run_id)}"


@pytest.mark.parametrize("update", [
    {"callback_query": {"id": "q1", "data": "gov:approve:123", "from": {"id": APPROVER_TG}}},
    {"callback_query": {"id": "q2", "data": "foo", "from": {"id": OTHER_TG}}},
    {"callback_query": {"id": "q3", "from": {"id": OTHER_TG}}},
    {"message": {"message_id": 1, "date": 1, "chat": {"id": OTHER_TG, "type": "private"},
                 "from": {"id": OTHER_TG}, "text": "approve all"}},
    {"edited_message": {"message_id": 1, "date": 1, "chat": {"id": 1, "type": "private"}}},
])
async def test_non_namespace_updates_are_ignored_counted_and_unanswered(tg, update):
    before = tg.state()
    calls_before = len(tg.mock.calls)
    update_id = tg.mock.add_update(update)
    await tg.poller.step()
    after = tg.state()
    assert after["ignored"] == before["ignored"] + 1
    assert after["offset"] == update_id + 1
    new = tg.mock.methods()[calls_before:]
    assert new == ["getUpdates"], new  # no Bot API call about the update itself
    assert tg.ledger("decision_refused") == [] and tg.decisions() == []


async def test_ignored_rate_warning_once_per_ten_minutes(tg, caplog):
    caplog.set_level(logging.WARNING, logger="reflex.telegram.poller")
    for _ in range(31):
        tg.mock.add_update({"message": {"message_id": 1, "date": 1, "text": "approve all",
                                        "chat": {"id": OTHER_TG, "type": "private"}}})
    await tg.poller.step()
    for _ in range(5):
        tg.mock.add_update({"message": {"message_id": 2, "date": 1, "text": "x",
                                        "chat": {"id": OTHER_TG, "type": "private"}}})
    await tg.poller.step()
    warnings = [r.getMessage() for r in caplog.records if "telegram_ignored_rate" in r.getMessage()]
    assert warnings == ["telegram_ignored_rate count=31"]
    assert tg.state()["ignored"] == 36
    tg.clock.now += 601
    tg.mock.add_update({"message": {"message_id": 3, "date": 1, "text": "y",
                                    "chat": {"id": OTHER_TG, "type": "private"}}})
    await tg.poller.step()
    assert len([r for r in caplog.records if "telegram_ignored_rate" in r.getMessage()]) == 1


async def test_same_update_twice_gives_one_decision(tg):
    run_id = await tg.proposal(A)
    await tg.drain()
    message = tg.message_of(run_id)
    data = f"rfx:a:{cards.button_ref(run_id)}"
    tg.mock.add_callback(data, from_user={"id": APPROVER_TG}, message=message)
    duplicate = dict(tg.mock.updates[-1])
    await tg.poller.step()
    tg.mock.updates.append(duplicate)  # Telegram re-delivers an update below the offset
    await tg.poller.step()
    assert [d[1] for d in tg.decisions(run_id)] == ["accepted"]
    assert len(tg.mock.answers()) == 1


async def test_crash_between_fetch_and_commit_refetches_and_decides_once(tg, monkeypatch):
    run_id = await tg.proposal(A)
    await tg.drain()
    real = callbacks.handle

    async def crash(conn, *args, **kwargs):
        await real(conn, *args, **kwargs)
        raise RuntimeError("worker killed before commit")

    monkeypatch.setattr(callbacks, "handle", crash)
    tg.mock.add_callback(f"rfx:a:{cards.button_ref(run_id)}", from_user={"id": APPROVER_TG},
                         message=tg.message_of(run_id))
    await tg.poller.step()
    assert tg.decisions(run_id) == [] and tg.run_state(run_id) == "proposed"
    assert tg.mock.answers() == [] and tg.state()["offset"] == 0
    monkeypatch.setattr(callbacks, "handle", real)
    await tg.poller.step()  # the update is fetched again from the unchanged offset
    assert [d[1] for d in tg.decisions(run_id)] == ["accepted"]
    assert tg.run_state(run_id) == "approved" and len(tg.mock.answers()) == 1


async def test_updates_are_processed_in_update_id_order(tg):
    first, second = await tg.proposal(A), await tg.proposal(B)
    await tg.drain()
    m1, m2 = tg.message_of(first), tg.message_of(second)
    tg.mock.add_callback(f"rfx:d:{cards.button_ref(second)}", from_user={"id": APPROVER_TG},
                         message=m2)
    tg.mock.add_callback(f"rfx:a:{cards.button_ref(first)}", from_user={"id": APPROVER_TG},
                         message=m1)
    tg.mock.updates.reverse()
    await tg.poller.step()
    updates = [d[7] for d in tg.decisions()]
    assert updates == sorted(updates) and len(updates) == 2
    assert [a["text"] for a in tg.mock.answers()] == ["Denied.", "Approved. Dispatching."]


async def test_get_updates_request_shape(tg):
    await tg.poller.step()
    (call,) = tg.mock.method_calls("getUpdates")
    assert call.payload == {"offset": 0, "timeout": 0, "limit": 100,
                            "allowed_updates": ["callback_query", "message"]}
    assert tg.state()["status"] == "ok" and tg.state()["last_poll_at"] is not None


async def test_production_long_poll_timeout_is_30_s(tg):
    from reflex.telegram.poller import POLL_TIMEOUT_S, Poller

    assert POLL_TIMEOUT_S == 30
    poller = Poller(tg.worker.ctx, tg.rt, ring=tg.sub.ring, sync_connect=lambda: None)
    assert poller.poll_timeout == 30


async def test_watchdog_callback_is_routed_and_not_counted_as_ignored(tg):
    from watchdog_support import CHAT_ID

    assert CHAT_ID == tg.worker.ctx.settings.approval_chat_id
    ref = tokens.new_alert_ref()
    data = tokens.build(tg.sub.ring, "recheck", ref, CHAT_ID)
    before = tg.state()
    tg.mock.add_callback(data, from_user={"id": APPROVER_TG},
                         message={"message_id": 9, "date": 1,
                                  "chat": {"id": CHAT_ID, "type": "private"}, "text": "x"})
    await tg.poller.step()
    after = tg.state()
    assert after["ignored"] == before["ignored"] and after["offset"] == tg.mock.next_update_id + 1
    (_s, _t, actor_type, _a, _subj, payload), = tg.ledger("watchdog_button_pressed")
    assert (actor_type, payload["outcome"], payload["action"]) == ("approver", "accepted",
                                                                   "recheck")
    (answer,) = tg.mock.answers()
    assert answer["text"].startswith("Re-check requested")


async def test_watchdog_callback_with_a_bad_mac_writes_nothing_but_is_answered(tg):
    from watchdog_support import CHAT_ID

    ref = tokens.new_alert_ref()
    data = tokens.build(tg.sub.ring, "snooze", ref, CHAT_ID)
    forged = data[:-2] + ("AA" if not data.endswith("AA") else "BB")
    tg.mock.add_callback(forged, from_user={"id": APPROVER_TG},
                         message={"message_id": 9, "date": 1,
                                  "chat": {"id": CHAT_ID, "type": "private"}, "text": "x"})
    await tg.poller.step()
    assert tg.ledger("watchdog_button_pressed") == []
    assert [a["text"] for a in tg.mock.answers()] == ["Refused: this button is not valid."]
    assert tg.state()["ignored"] == 0
