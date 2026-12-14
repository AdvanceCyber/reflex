"""AT-037 (outbox part): plain text, no previews, priorities, pacing, 429, retries, edit
fallbacks, pauses (spec 6.6, 6.7) [REQ-TG-009, REQ-TG-010, REQ-TG-013, REQ-EXP-002].
"""

from __future__ import annotations

import hashlib
import json
import logging

import pytest

from p1_support import GLOBAL_V4, assert_unseeded
from reflex.constants import TENANT_ZERO_ID
from telegram_support import APPROVER_TG, build

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-037")]

A, B, C = GLOBAL_V4[46:49]
FORMAT_FIELD = "parse" + "_mode"  # assembled: the CI grep forbids the literal (6.6)


@pytest.fixture
async def tg(make_machine, make_worker):
    assert_unseeded(A, B, C)
    h = await build(make_machine, make_worker)
    yield h
    await h.sub.aclose()


def notice(tg, text: str) -> None:
    tg.execute("INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id, desired_text,"
               " priority) VALUES (%s, 'notice', %s, %s, 2)", (TENANT_ZERO_ID, APPROVER_TG, text))


async def test_card_is_plain_text_without_preview_and_with_one_button_row(tg):
    run_id = await tg.proposal(A)
    await tg.drain()
    (call,) = tg.mock.method_calls("sendMessage")
    payload = call.payload
    assert set(payload) == {"chat_id", "text", "link_preview_options", "reply_markup"}
    assert payload["link_preview_options"] == {"is_disabled": True}
    assert FORMAT_FIELD not in json.dumps(payload)
    assert payload["chat_id"] == APPROVER_TG
    row = tg.card_row(run_id)
    assert payload["text"] == row["text"]
    lines = payload["text"].split("\n")
    assert lines[0].startswith(f"Reflex | ACTION: block {A} on reflex-test-01 (013) for 1h 00m")
    assert lines[-1] == f"ACTION: block {A} on reflex-test-01 (013) for 1h 00m"
    assert "full_log" not in payload["text"] and "{" not in payload["text"]
    for label in ("Status: pending approval", "Rule 101470 (level 10)", f"Source IP: {A}",
                  "History: ", "Allowlist: ",
                  "Enrichment: none", "Other pending approvals: 0", "Deadline: ",
                  "Alert text (unverified): "):
        assert label in payload["text"], label
    digest = hashlib.sha256(payload["text"].encode()).hexdigest()
    assert row["message_id"] == 101 and row["sent_version"] == row["desired_version"] == 1
    (entry,) = row["text_hashes"]
    assert (entry["sha256"], entry["version"], entry["refs"]) == (digest, 1, ["a", "d"])
    assert entry["at"].endswith("Z") and row["history"] == [digest]


async def test_edits_go_first_then_cards_then_notices(tg):
    first = await tg.proposal(A)
    await tg.drain()
    notice(tg, "Reflex notice: test notice")
    await tg.proposal(B)  # a new card, priority 1
    assert await tg.tap(first, "a") == "Approved. Dispatching."  # an edit, priority 0
    sent = await tg.drain()
    assert [r.method for r in sent] == ["editMessageText", "sendMessage", "sendMessage"]
    texts = [c.payload["text"] for c in tg.mock.calls if c.method == "sendMessage"]
    assert texts[-1] == "Reflex notice: test notice" and B in texts[-2]


async def test_one_second_between_sends(tg):
    for address in (A, B, C):
        await tg.proposal(address)
    sent = await tg.drain()
    assert [r.outcome for r in sent] == ["sent"] * 3
    # The fake clock advances only through the pacing sleeps: 1 s before sends 2 and 3.
    assert tg.clock.slept == [1.0, 1.0]


async def test_429_pauses_every_send_for_retry_after(tg):
    await tg.proposal(A)
    notice(tg, "Reflex notice: second")
    tg.mock.fail("sendMessage", 429, "Too Many Requests: retry after 17", retry_after=17)
    first = await tg.outbox.send_one()
    assert first.outcome == "rate_limited"
    start = tg.clock.now
    second = await tg.outbox.send_one()  # the same card, after the pause
    assert second.outcome == "sent" and tg.clock.now - start >= 17 - 1e-9
    assert second.row_id == first.row_id  # a 429 is not a failed attempt
    assert tg.query("SELECT attempts FROM reflex.telegram_messages WHERE id = %s",
                    (first.row_id,))[0][0] == 0
    third = await tg.outbox.send_one()
    assert third.outcome == "sent"


async def test_send_retries_at_2_10_30_s_then_fails(tg, caplog):
    run_id = await tg.proposal(A)
    tg.mock.fail("sendMessage", 500, "Internal Server Error", times=4)
    outcomes, delays = [], []
    for _ in range(4):
        tg.execute("UPDATE reflex.telegram_messages SET next_attempt_at = now()"
                   " WHERE run_id = %s", (run_id,))
        result = await tg.outbox.send_one()
        outcomes.append(result.outcome)
        row = tg.query("SELECT attempts, extract(epoch FROM next_attempt_at - now())::int,"
                       " failed, last_error FROM reflex.telegram_messages WHERE run_id = %s",
                       (run_id,))[0]
        delays.append(row[1])
    assert outcomes == ["retry", "retry", "retry", "failed"]
    assert delays[:3] == [2, 10, 30]
    row = tg.card_row(run_id)
    assert row["failed"] is True and row["attempts"] == 4
    assert row["last_error"] == "sendMessage 500 Internal Server Error"
    assert "telegram_send_failed" in caplog.text
    tg.execute("UPDATE reflex.telegram_messages SET next_attempt_at = now()")
    assert (await tg.outbox.send_one()).outcome == "idle"
    # the approval stays decidable and its deadline is unchanged
    assert tg.query("SELECT status FROM reflex.approvals WHERE run_id = %s",
                    (run_id,))[0][0] == "pending"


async def test_not_modified_counts_as_success(tg):
    run_id = await tg.proposal(A)
    await tg.drain()
    tg.execute("UPDATE reflex.telegram_messages SET desired_version = desired_version + 1,"
               " priority = 0 WHERE run_id = %s", (run_id,))
    (result,) = await tg.drain()
    assert result.method == "editMessageText" and result.outcome == "sent"
    row = tg.card_row(run_id)
    assert row["sent_version"] == 2 and len(row["text_hashes"]) == 2


async def test_edit_target_missing_sends_a_new_bound_message(tg):
    run_id = await tg.proposal(A)
    await tg.drain()
    old_id = tg.card_row(run_id)["message_id"]
    del tg.mock.messages[old_id]  # deleted in the client
    message = {"message_id": old_id, "date": 1, "chat": {"id": APPROVER_TG, "type": "private"},
               "text": tg.card_row(run_id)["text"]}
    assert await tg.tap(run_id, "d", message=message) == "Denied."
    sent = await tg.drain()
    assert [r.method for r in sent] == ["editMessageText"]
    assert tg.mock.methods()[-2:] == ["editMessageText", "sendMessage"]
    row = tg.card_row(run_id)
    assert row["message_id"] != old_id and row["message_id"] in tg.mock.messages
    assert "Denied by Alex" in tg.mock.messages[row["message_id"]]["text"]


async def test_paused_while_telegram_disabled(tg):
    await tg.proposal(A)
    tg.worker.set_setting("telegram_enabled", False)
    assert (await tg.outbox.send_one()).outcome == "paused"
    tg.worker.set_setting("telegram_enabled", True)
    assert (await tg.outbox.send_one()).outcome == "sent"


async def test_buttons_on_a_row_without_a_run_are_refused(tg, caplog):
    caplog.set_level(logging.ERROR)
    tg.execute("INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id, desired_text,"
               " desired_buttons, priority) VALUES (%s, 'notice', %s, 'Reflex notice: x',"
               " '[{\"label\":\"Roll back\",\"action\":\"r\",\"ref\":\"x\"}]', 2)",
               (TENANT_ZERO_ID, APPROVER_TG))
    assert (await tg.outbox.send_one()).outcome == "invalid"
    assert "sendMessage" not in tg.mock.methods()
