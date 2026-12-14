"""AT-060: card integrity (spec 6.4, 6.5; QA ADV-TG-04, -05, -07, -08, -12, -15, -19, -21;
W-A45-09, W-A47-05) [REQ-TG-015, REQ-CISO-036, REQ-CISO-004].

Callback queries are synthetic: built by the test from the message Reflex sent
through the mocked Bot API (D-014).
"""

from __future__ import annotations

import datetime as dt
import logging
import unicodedata

import pytest

from p1_support import GLOBAL_V4, alert, assert_unseeded
from reflex.services import expiry
from reflex.telegram import cards
from reflex.worker.scheduler import step_revalidation
from telegram_support import APPROVER_TG, OTHER_TG, build

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-060")]

A, B, C, D = GLOBAL_V4[50:54]
MISMATCH = "Refused: this card does not match Reflex's record. Use the Reflex page."


@pytest.fixture
async def tg(make_machine, make_worker):
    assert_unseeded(A, B, C, D)
    h = await build(make_machine, make_worker)
    yield h
    await h.sub.aclose()


def mismatch_logged(caplog, run_id: str) -> bool:
    return any(f"card_mismatch run_id={run_id}" in r.getMessage() for r in caplog.records)


def refused(tg, run_id: str) -> list[tuple[str, str, str]]:
    """``(decision, reason, channel)`` of the run's ``decision_refused`` entries."""
    return [(r[5]["decision"], r[5]["reason"], r[5]["channel"]) for r in
            tg.ledger("decision_refused") if r[4].get("run_id") == run_id]


async def sent_card(tg, address: str) -> str:
    run_id = await tg.proposal(address)
    await tg.drain()
    return run_id


async def test_unaltered_card_is_accepted(tg, caplog):
    run_id = await sent_card(tg, A)
    assert await tg.tap(run_id, "a") == "Approved. Dispatching."
    assert tg.mismatch_notices() == [] and not mismatch_logged(caplog, run_id)


@pytest.mark.parametrize("alter", [
    lambda t: t[:-1] + ("x" if t[-1] != "x" else "y"),  # one character
    lambda t: t + "\n",                                   # trailing newline
    lambda _t: "",                                        # empty text
])
async def test_altered_text_is_card_mismatch_with_ledger_log_and_notice(tg, caplog, alter):
    run_id = await sent_card(tg, A)
    text = tg.card_row(run_id)["text"]
    answer = await tg.tap(run_id, "a", message=tg.message_of(run_id, text=alter(text)))
    assert answer == MISMATCH
    assert tg.run_state(run_id) == "proposed"
    assert refused(tg, run_id) == [("approve", "card_mismatch", "telegram")]
    (decision,) = tg.decisions(run_id)
    assert decision[1:4] == ("refused", "card_mismatch", "telegram")
    assert decision[6] == str(APPROVER_TG)
    assert mismatch_logged(caplog, run_id)
    assert tg.mismatch_notices() == [
        "Reflex notice: a tap on a card Reflex did not send was refused. The bot token may be"
        " compromised. Follow the bot-token rotation runbook."]


async def test_nfc_equivalent_reencoding_is_card_mismatch(tg):
    body = alert(A)
    body["rule"]["description"] = "Cafe\u0301 login brute force"  # NFD in the alert
    response = await tg.machine.post(body)
    assert response.status_code == 202
    run_id = str(tg.query("SELECT id FROM reflex.runs WHERE host(srcip) = %s", (A,))[0][0])
    await tg.drain()
    text = tg.card_row(run_id)["text"]
    assert "Caf\u00e9" in text  # the sanitiser stored NFC
    nfd = unicodedata.normalize("NFD", text)
    assert nfd != text
    assert await tg.tap(run_id, "a", message=tg.message_of(run_id, text=nfd)) == MISMATCH


async def test_foreign_chat_with_the_genuine_message_id(tg, caplog):
    run_id = await sent_card(tg, A)
    message = tg.message_of(run_id, chat_id=OTHER_TG)
    assert await tg.tap(run_id, "a", message=message) == MISMATCH
    assert mismatch_logged(caplog, run_id) and len(tg.mismatch_notices()) == 1


async def test_message_id_of_another_runs_card(tg):
    first, second = await sent_card(tg, A), await sent_card(tg, B)
    assert await tg.tap(first, "a", message=tg.message_of(second)) == MISMATCH
    assert tg.run_state(first) == tg.run_state(second) == "proposed"


async def test_notice_rows_carry_roll_back_only(tg):
    run_id = await tg.block_run(A, "rollback_failed",
                                notice="ROLLBACK FAILED for x on agent 013 after 6 attempts.")
    await tg.drain()
    notice = tg.message_of(run_id, kind="notice")
    tg.approver(APPROVER_TG + 1, name="Second")  # a second approver on the same tenant
    assert await tg.tap(run_id, "a", message=notice) == MISMATCH
    assert await tg.tap(run_id, "d", message=notice) == MISMATCH
    assert refused(tg, run_id) == [("approve", "card_mismatch", "telegram"),
                                   ("deny", "card_mismatch", "telegram")]
    assert await tg.tap(run_id, "r", message=notice) == "Rollback requested."  # W-A45-09
    assert tg.run_state(run_id) == "rollback_pending"
    assert tg.query("SELECT rollback_cycle FROM reflex.runs WHERE id = %s",
                    (run_id,))[0][0] == 2
    (_s, _t, actor_type, actor_id, _subj, payload), = tg.ledger("rollback_requested")
    assert (actor_type, actor_id, payload["channel"], payload["from_state"]) == (
        "approver", f"telegram:{APPROVER_TG}", "telegram", "rollback_failed")
    assert payload["requested_by_type"] == "approver"


@pytest.mark.parametrize("message", [None, "date0"])
async def test_inaccessible_message(tg, caplog, message):
    run_id = await sent_card(tg, A)
    if message == "date0":
        message = {"message_id": tg.card_row(run_id)["message_id"], "date": 0,
                   "chat": {"id": APPROVER_TG, "type": "private"}}
    answer = await tg.tap(run_id, "a", message=message)
    assert answer == "Refused: message not accessible. Use the Reflex page."
    assert refused(tg, run_id) == [("approve", "message_inaccessible", "telegram")]
    assert tg.mismatch_notices() == [] and not mismatch_logged(caplog, run_id)


async def test_decided_card_current_text_with_a_button_never_shown(tg, caplog):
    run_id = await sent_card(tg, A)
    assert await tg.tap(run_id, "d") == "Denied."
    await tg.drain()  # the decided card's newest text, refs []
    row = tg.card_row(run_id)
    assert row["text_hashes"][-1]["refs"] == []
    assert await tg.tap(run_id, "a") == MISMATCH
    assert refused(tg, run_id) == [("approve", "card_mismatch", "telegram")]
    assert mismatch_logged(caplog, run_id) and len(tg.mismatch_notices()) == 1


async def test_rollback_tap_on_an_active_card_and_by_a_non_approver(tg):
    run_id = await tg.block_run(A)
    await tg.drain()
    row = tg.card_row(run_id)
    assert row["text_hashes"][-1]["refs"] == ["r"]
    assert await tg.tap(run_id, "a") == MISMATCH  # the active card shows Roll back only
    answer = await tg.tap(run_id, "r", from_id=OTHER_TG)
    assert answer == "Refused: you are not an approver for this tenant."
    assert tg.run_state(run_id) == "active"
    seen = tg.message_of(run_id)  # the card as Alex sees it, with Roll back
    assert await tg.tap(run_id, "r", message=seen) == "Rollback requested."
    assert tg.run_state(run_id) == "rollback_pending"
    # AT-041's second press on the same card before the edit reached Telegram
    assert await tg.tap(run_id, "r", message=seen) == \
        "Rollback is not available in state rollback_pending."
    await tg.drain()
    # after the edit: the old text within 30 s is stale; the new text shows no button
    assert await tg.tap(run_id, "r", message=seen) == "Card updated, tap again."
    assert await tg.tap(run_id, "r") == MISMATCH
    assert [r[1] for r in refused(tg, run_id)] == [
        "card_mismatch", "not_approver", "invalid_state", "card_stale", "card_mismatch"]
    assert len(tg.ledger("rollback_requested")) == 1


async def test_rollback_press_on_genuine_text_in_a_wrong_state_is_invalid_state(tg):
    run_id = await tg.block_run(A)
    await tg.drain()
    message = tg.message_of(run_id)
    tg.execute("UPDATE reflex.runs SET state = 'rollback_pending',"
               " rollback_next_attempt_at = '2099-01-01' WHERE id = %s", (run_id,))
    answer = await tg.tap(run_id, "r", message=message)
    assert answer == "Rollback is not available in state rollback_pending."
    assert refused(tg, run_id) == [("rollback", "invalid_state", "telegram")]


async def test_t3r_denial_old_text_is_revalidation_refusal_without_escalation(tg, caplog):
    run_id = await sent_card(tg, A)
    pre_denial = tg.card_row(run_id)["text"]
    tg.worker.set_setting("dispatch_enabled", False)  # the act kill switch
    await step_revalidation(tg.worker.ctx)
    assert tg.run_state(run_id) == "denied"
    await tg.drain()  # the T3r edit is sent
    later = tg.worker.db_now() + dt.timedelta(seconds=45)
    await tg.worker.freeze(later)
    caplog.clear()
    states = tg.query("SELECT r.updated_at FROM reflex.runs r WHERE id = %s", (run_id,))
    answer = await tg.tap(run_id, "a", message=tg.message_of(run_id, text=pre_denial))
    assert answer == "Refused: proposal no longer valid (dispatch_disabled)."
    assert refused(tg, run_id)[-1] == ("approve", "revalidation:dispatch_disabled", "telegram")
    assert not mismatch_logged(caplog, run_id) and tg.mismatch_notices() == []
    assert tg.query("SELECT r.updated_at FROM reflex.runs r WHERE id = %s", (run_id,)) == states
    # the same tap with text Reflex never sent
    answer = await tg.tap(run_id, "a", message=tg.message_of(run_id, text=pre_denial + "!"))
    assert answer == MISMATCH
    assert mismatch_logged(caplog, run_id) and len(tg.mismatch_notices()) == 1


async def test_after_t4_text_never_sent_is_card_mismatch(tg, caplog):
    run_id = await sent_card(tg, A)
    deadline = tg.query("SELECT deadline FROM reflex.approvals WHERE run_id = %s",
                        (run_id,))[0][0]
    await tg.worker.freeze(deadline + dt.timedelta(seconds=1))
    await expiry.expire_due_approvals(tg.worker.pool, test_mode=True)
    await tg.drain()
    forged = tg.message_of(run_id, text="Reflex | ACTION: block 192.0.2.1 forever")
    assert await tg.tap(run_id, "a", message=forged) == MISMATCH
    assert mismatch_logged(caplog, run_id) and len(tg.mismatch_notices()) == 1


@pytest.mark.parametrize("data", [
    "rfx:x:" + "A" * 22,
    "rfx:a:" + "A" * 21,
    "rfx:a:" + "A" * 23,
    "rfx:a:" + "A" * 20 + "+A",
    "rfx:a:" + "A" * 20 + "/A",
    "rfx:a:" + "A" * 20 + "==",
    "rfx:a:" + "A" * 59,  # 65 bytes
    "rfx:",
])
async def test_malformed_rfx_data(tg, caplog, data):
    run_id = await sent_card(tg, A)
    caplog.set_level(logging.ERROR)
    ledger_before = len(tg.ledger())
    answer = await tg.tap(run_id, "a", data=data)
    assert answer == "Not recognised. Use the Reflex page."
    assert f"telegram_callback_malformed from_id={APPROVER_TG}" in caplog.text
    assert len(tg.ledger()) == ledger_before and tg.decisions() == []
    assert len(tg.mismatch_notices()) == 1
    assert tg.state()["ignored"] == 0


async def test_valid_grammar_naming_no_run_is_card_mismatch(tg, caplog):
    run_id = await sent_card(tg, A)
    import uuid

    missing = str(uuid.uuid4())
    answer = await tg.tap(run_id, "a", data=f"rfx:a:{cards.button_ref(missing)}")
    assert answer == MISMATCH
    (row,) = tg.query("SELECT run_id, decision, outcome, reason, channel, presented_identifier"
                      " FROM reflex.decisions")
    assert row == (None, "approve", "refused", "card_mismatch", "telegram", str(APPROVER_TG))
    (_s, _t, actor_type, _a, subject, payload), = tg.ledger("decision_refused")
    assert subject == {} and payload["reason"] == "card_mismatch"
    assert f"card_mismatch run_id={missing}" in caplog.text
    assert len(tg.mismatch_notices()) == 1


async def test_escalation_notice_at_most_once_per_ten_minutes(tg):
    run_id = await sent_card(tg, A)
    bad = tg.message_of(run_id, text="forged")
    for _ in range(3):
        assert await tg.tap(run_id, "a", message=bad) == MISMATCH
    assert len(tg.mismatch_notices()) == 1
    tg.clock.now += 601
    await tg.tap(run_id, "a", message=bad)
    assert len(tg.mismatch_notices()) == 2
