"""AT-037 (checks part): getMe, getWebhookInfo, getChat, the poller error table, the token
file (spec 6.1, 6.2, 6.3; QA ADV-TG-23) [REQ-TG-001, REQ-TG-002, REQ-CISO-012,
REQ-CISO-014].
"""

from __future__ import annotations

import logging

import pytest

from p1_support import GLOBAL_V4, assert_unseeded
from reflex.services import status as status_service
from telegram_support import APPROVER_TG, OTHER_TG, build

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-037")]

A = GLOBAL_V4[44]
# Assembled so the CI forbidden-strings grep stays clean (REQ-TG-016).
WEBHOOK_WRITES = ("set" + "Webhook", "delete" + "Webhook")
CONFLICT = "another consumer or a webhook is using the Reflex bot token"


@pytest.fixture
async def make_tg(make_machine, make_worker):
    assert_unseeded(A)
    built = []

    async def make(**kwargs):
        h = await build(make_machine, make_worker, **kwargs)
        built.append(h)
        return h

    yield make
    for h in built:
        await h.sub.aclose()


def never_writes_webhooks(tg) -> None:
    assert not set(tg.mock.methods()) & set(WEBHOOK_WRITES)


async def test_startup_sequence_in_order_and_ok_after_the_first_poll(make_tg, caplog):
    caplog.set_level(logging.INFO, logger="reflex.telegram")
    tg = await make_tg()
    assert tg.mock.methods() == ["getMe", "getWebhookInfo", "getChat"]
    assert tg.mock.method_calls("getChat")[0].payload == {"chat_id": APPROVER_TG}
    assert tg.state()["status"] == "starting" and tg.state()["webhook_checked"] is not None
    assert "telegram_getme id=1000000001 username=ReflexExampleBot can_join_groups=false" \
        " supports_inline_queries=false" in caplog.text
    await tg.poller.step()
    assert tg.state()["status"] == "ok"
    assert await tg.rt.outbox_allowed()
    never_writes_webhooks(tg)


async def test_other_bot_id_is_mismatch_no_polling_and_no_sends(make_tg, caplog):
    tg = await make_tg(mock_options={"bot_id": 8000000001})
    assert tg.state()["status"] == "bot_id_mismatch"
    assert "bot_id_mismatch got=8000000001" in caplog.text
    await tg.proposal(A)
    for _ in range(3):
        await tg.poller.step()
    assert await tg.drain() == []
    assert tg.mock.methods() == ["getMe"]  # no getUpdates, no send, no edit
    tg.clock.now += 599
    await tg.poller.step()
    assert tg.mock.methods() == ["getMe"]
    tg.clock.now += 2  # retried every 10 min
    await tg.poller.step()
    assert tg.mock.methods() == ["getMe", "getMe"]


async def test_mismatch_clears_when_the_token_is_fixed(make_tg):
    tg = await make_tg(mock_options={"bot_id": 8000000001})
    tg.mock.bot_id = 1000000001
    tg.clock.now += 601
    await tg.poller.step()
    assert tg.mock.methods()[-1] == "getUpdates"
    assert tg.state()["status"] == "ok"


async def test_webhook_set_is_conflict_with_one_notice_and_no_polling(make_tg, caplog):
    tg = await make_tg(mock_options={"webhook_url": "https://hooks.example.net/secret/path"})
    assert tg.state()["status"] == "conflict"
    assert "telegram_webhook_set host=hooks.example.net" in caplog.text
    assert "secret/path" not in caplog.text
    for _ in range(3):
        await tg.poller.step()
    assert "getUpdates" not in tg.mock.methods()
    assert [n for n in tg.notices() if CONFLICT in n] == [
        "Reflex notice: " + CONFLICT + ". Polling stopped. Follow the bot-token rotation runbook."]
    tg.clock.now += 601  # re-checked every 10 min, still set: no second notice
    await tg.poller.step()
    assert tg.mock.methods().count("getWebhookInfo") == 2
    assert len([n for n in tg.notices() if CONFLICT in n]) == 1
    tg.mock.webhook_url = ""
    tg.clock.now += 601
    await tg.poller.step()
    assert tg.mock.methods()[-1] == "getUpdates" and tg.state()["status"] == "ok"
    never_writes_webhooks(tg)


async def test_webhook_found_while_polling_stops_polling(make_tg):
    tg = await make_tg()
    await tg.poller.step()
    tg.mock.webhook_url = "https://other.example/hook"
    tg.clock.now += 601  # the 10-minute check while polling
    calls = len(tg.mock.calls)
    await tg.poller.step()
    assert tg.mock.methods()[calls:] == ["getWebhookInfo"]
    assert tg.state()["status"] == "conflict"
    never_writes_webhooks(tg)


async def test_409_is_conflict_one_notice_per_transition_then_webhook_check(make_tg, caplog):
    tg = await make_tg()
    tg.mock.fail("getUpdates", 409, "Conflict: terminated by other getUpdates request", times=2)
    wait = await tg.poller.step()
    assert wait == 60 and tg.state()["status"] == "conflict"
    assert "telegram_conflict" in caplog.text
    tg.clock.now += 60
    await tg.poller.step()  # getWebhookInfo, then getUpdates: 409 again
    assert tg.mock.methods()[-2:] == ["getWebhookInfo", "getUpdates"]
    assert len([n for n in tg.notices() if CONFLICT in n]) == 1  # same transition
    tg.clock.now += 60
    await tg.poller.step()
    assert tg.state()["status"] == "ok"
    tg.mock.fail("getUpdates", 409, "Conflict")
    await tg.poller.step()
    assert len([n for n in tg.notices() if CONFLICT in n]) == 2  # a new transition
    never_writes_webhooks(tg)


async def test_401_is_error_then_get_me_again_after_60_s(make_tg):
    tg = await make_tg()
    tg.mock.fail("getUpdates", 401, "Unauthorized")
    assert await tg.poller.step() == 60
    assert tg.state()["status"] == "error"
    tg.clock.now += 61
    calls = len(tg.mock.calls)
    await tg.poller.step()
    assert tg.mock.methods()[calls:][:1] == ["getMe"]
    assert tg.state()["status"] == "ok"


async def test_429_waits_retry_after(make_tg):
    tg = await make_tg()
    tg.mock.fail("getUpdates", 429, "Too Many Requests: retry after 7", retry_after=7)
    assert await tg.poller.step() == 7


async def test_other_failures_back_off_and_error_after_three(make_tg):
    tg = await make_tg()
    await tg.poller.step()
    tg.mock.fail("getUpdates", 502, "Bad Gateway", times=2)
    tg.mock.fail_transport("getUpdates", times=5)
    waits = [await tg.poller.step() for _ in range(7)]
    assert waits == [1, 2, 4, 8, 16, 30, 30]
    assert tg.state()["status"] == "error"
    assert await tg.poller.step() == 0  # success resets
    assert tg.state()["status"] == "ok" and tg.poller.failures == 0


async def test_two_failures_do_not_yet_report_error(make_tg):
    tg = await make_tg()
    await tg.poller.step()
    tg.mock.fail("getUpdates", 500, times=2)
    await tg.poller.step()
    await tg.poller.step()
    assert tg.state()["status"] == "ok"


@pytest.mark.parametrize("chat", [
    {"id": APPROVER_TG, "type": "group"},
    {"id": APPROVER_TG, "type": "supergroup"},
    {"id": APPROVER_TG, "type": "channel"},
])
async def test_non_private_approval_chat_sends_nothing_but_polling_runs(make_tg, chat, caplog):
    tg = await make_tg(mock_options={"chat": chat})
    assert f"telegram_chat_invalid type={chat['type']}" in caplog.text
    await tg.proposal(A)
    await tg.poller.step()
    assert "getUpdates" in tg.mock.methods()
    assert await tg.drain() == [] and "sendMessage" not in tg.mock.methods()
    assert tg.state()["status"] == "error"
    with tg.worker.db.connect("app") as conn:  # the 5.8.1 field `reflex status` reports
        snapshot = status_service.read_snapshot(conn, test_mode=True)
    assert status_service.telegram_status(snapshot) == "error"


async def test_chat_id_not_an_active_approver_sends_nothing(make_tg):
    tg = await make_tg(approver=False)
    tg.approver(OTHER_TG)
    await tg.proposal(A)
    await tg.poller.step()
    assert await tg.drain() == [] and tg.state()["status"] == "error"
    checks = tg.mock.methods().count("getChat")
    tg.approver(APPROVER_TG)  # `reflex approver add`: the poller re-checks at once
    await tg.poller.step()
    assert tg.mock.methods().count("getChat") == checks + 1
    assert tg.state()["status"] == "ok"
    assert [r.method for r in await tg.drain()] == ["sendMessage"]


async def test_approver_removal_triggers_a_chat_recheck(make_tg):
    tg = await make_tg()
    await tg.poller.step()
    tg.execute("UPDATE reflex.approvers SET active = false, deactivated_at = now()")
    await tg.poller.step()
    assert tg.mock.methods().count("getChat") == 2 and tg.state()["status"] == "error"
    assert not await tg.rt.outbox_allowed()


async def test_botfather_drift_warns_queues_one_notice_and_keeps_polling(make_tg, caplog):
    tg = await make_tg(mock_options={"can_join_groups": True})
    assert "telegram_botfather_drift can_join_groups=true supports_inline_queries=false" \
        in caplog.text
    await tg.rt.check_me()  # a later check in the same process: no second notice
    drift = [n for n in tg.notices() if "bot settings changed" in n]
    assert drift == ["Reflex notice: bot settings changed: can_join_groups=true,"
                     " supports_inline_queries=false."]
    await tg.poller.step()
    assert tg.state()["status"] == "ok"


async def test_empty_token_file_is_a_telegram_error_only(make_tg, caplog):
    tg = await make_tg(token="")
    assert tg.mock.calls == []
    assert tg.state()["status"] == "error"
    assert "telegram_token_missing" in caplog.text
    await tg.poller.step()
    assert tg.mock.calls == [] and await tg.drain() == []


async def test_get_me_transport_error_is_error_with_backoff(make_tg):
    tg = await make_tg(start=False)
    tg.mock.fail_transport("getMe")
    await tg.start()
    assert tg.state()["status"] == "error"
    assert tg.mock.methods() == ["getMe"]
    assert await tg.poller.step() <= 1.0
    tg.clock.now += 1.0
    await tg.poller.step()
    assert tg.mock.methods() == ["getMe", "getMe", "getWebhookInfo", "getChat", "getUpdates"]
