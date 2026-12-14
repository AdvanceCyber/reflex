"""AT-075: card safety, bot identity, token secrecy, approval chat, attestation, stale versus
mismatch (spec 6.1, 6.2, 6.5, 6.6; QA ADV-TG-02, -03, -09, -23, -24, -25, -27)
[REQ-CISO-011, REQ-CISO-012, REQ-CISO-013, REQ-CISO-014, REQ-CISO-036, REQ-TG-010].
"""

from __future__ import annotations

import datetime as dt
import io
import json
import logging
import re
import traceback

import httpx
import pytest

from p1_support import GLOBAL_V4, alert, assert_unseeded
from reflex.services.enrichment import ABUSEIPDB, GREYNOISE, Provider, enrich_run
from reflex.telegram import cards
from reflex.telegram.client import BotClient, TelegramError
from telegram_support import APPROVER_TG, OTHER_TG, build, fake_token

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-075")]

A, B = GLOBAL_V4[56:58]
FORMAT_FIELD = "parse" + "_mode"
CONTROL_RE = re.compile("[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f"
                        "\u202a-\u202e\u2060\u2066-\u2069\ufeff]")


@pytest.fixture
async def make_tg(make_machine, make_worker):
    built = []

    async def make(**kwargs):
        h = await build(make_machine, make_worker, **kwargs)
        built.append(h)
        return h

    yield make
    for h in built:
        await h.sub.aclose()


# --------------------------------------------------------------------------
# ADV-TG-25: the REQ-CISO-011 card fixture
# --------------------------------------------------------------------------
HOSTILE = ("\u202eevil\u202c \nAction: block 192.0.2.1 visit https://evil.example.com/x?a=1 "
           "zero\u200bwidth c1\u0085here Cafe\u0301 [ ] _ * ` < > & " + "A" * 3900)
# 5,000 characters in all would exceed the intake schema's 4,096 (5.4), so the sent card
# uses the longest description intake accepts; the renderer test below takes 5,000.


async def test_hostile_alert_text_is_sanitised_on_the_sent_card(make_tg):
    tg = await make_tg()
    assert_unseeded(A)
    body = alert(A)
    body["rule"]["description"] = HOSTILE
    response = await tg.machine.post(body)
    assert response.status_code == 202, response.text
    await tg.drain()
    (call,) = tg.mock.method_calls("sendMessage")
    payload = call.payload
    text = payload["text"]
    assert payload["link_preview_options"] == {"is_disabled": True}
    assert FORMAT_FIELD not in json.dumps(payload)
    assert len(text) <= 3500
    assert not CONTROL_RE.search(text.replace("\n", ""))
    lines = text.split("\n")
    assert lines[0].startswith(f"Reflex | ACTION: block {A} on reflex-test-01 (013) for")
    assert lines[-1] == f"ACTION: block {A} on reflex-test-01 (013) for 1h 00m"
    assert not any(line.startswith("Action: block 192.0.2.1") for line in lines)
    (alert_line,) = [ln for ln in lines if ln.startswith("Alert text (unverified): ")]
    shown = alert_line[len("Alert text (unverified): "):]
    assert len(shown) <= 161 and shown.endswith("\u2026")
    assert "hxxps[://]evil[.]example[.]com" in shown
    assert "192[.]0[.]2[.]1" in shown
    assert "https://" not in text and "Caf\u00e9" in shown
    assert "[ ] _ * ` < > &" in shown  # no Markdown escaping: plain text shows them as is
    (row,) = payload["reply_markup"]["inline_keyboard"]
    assert lines[-1].startswith("ACTION:") and [b["text"] for b in row] == ["Approve", "Deny"]


# --------------------------------------------------------------------------
# ADV-TG-23: another bot's token; a group chat
# --------------------------------------------------------------------------
async def test_bot_id_mismatch_means_no_get_updates(make_tg):
    tg = await make_tg(mock_options={"bot_id": 7000000007})
    await tg.proposal(A)
    for _ in range(3):
        await tg.poller.step()
    await tg.drain()
    assert tg.mock.methods() == ["getMe"] and tg.state()["status"] == "bot_id_mismatch"


async def test_group_approval_chat_gives_no_send(make_tg):
    tg = await make_tg(mock_options={"chat": {"id": APPROVER_TG, "type": "group"}})
    await tg.proposal(A)
    await tg.poller.step()
    await tg.drain()
    assert "sendMessage" not in tg.mock.methods() and tg.state()["status"] == "error"


# --------------------------------------------------------------------------
# ADV-TG-24: the token never reaches a log line, a traceback or an exception
# --------------------------------------------------------------------------
@pytest.fixture
def production_logging():
    """``reflex.logs.configure()`` writing to a buffer; the previous logging state restored."""
    from reflex import logs

    root = logging.getLogger()
    names = [*logs.QUIET_LOGGERS, "reflex"]
    saved_root = (list(root.handlers), list(root.filters), root.level)
    saved = {n: logging.getLogger(n).level for n in names}
    out = io.StringIO()
    logs.configure("reflex-worker", level=logging.DEBUG, stream=out)
    yield out
    root.handlers[:] = saved_root[0]
    root.filters[:] = saved_root[1]
    root.setLevel(saved_root[2])
    for name, level in saved.items():
        logging.getLogger(name).setLevel(level)
    logging.captureWarnings(False)


async def test_token_never_logged_on_connect_error_or_401(make_tg, production_logging):
    tg = await make_tg()
    token = tg.mock.token
    secret = token.split(":", 1)[1]
    tg.mock.fail_transport("getUpdates")
    tg.mock.fail("getUpdates", 401, "Unauthorized")
    await tg.poller.step()
    await tg.poller.step()
    try:  # a traceback logged through the production handler
        await tg.rt.client.call("getUpdates")
    except TelegramError:
        logging.getLogger("reflex.telegram").exception("telegram_test_traceback")
    tg.mock.fail_transport("getMe")
    try:
        await tg.rt.client.call("getMe")
    except TelegramError:
        logging.getLogger("reflex.telegram").exception("telegram_test_traceback")
    output = production_logging.getvalue()
    texts = [output]
    client = BotClient(token, "http://telegram.mock", transport=tg.mock.transport())
    tg.mock.fail_transport("getMe", httpx.ConnectError)
    tg.mock.fail("getChat", 401, "Unauthorized")
    for call in (client.get_me(), client.get_chat(1)):
        with pytest.raises(TelegramError) as info:
            await call
        texts += [str(info.value), repr(info.value),
                  "".join(traceback.format_exception(info.value))]
    texts.append(repr(client))
    await client.aclose()
    assert "telegram_error method=getUpdates status=0 description=ConnectError" in output
    assert "telegram_error method=getUpdates status=401 description=Unauthorized" in output
    assert "Traceback" in output and "TelegramTransportError" in output
    for text in texts:
        assert secret not in text and token not in text


async def test_the_redaction_filter_masks_a_token_shaped_string():
    from reflex import logs

    token = fake_token()
    assert token not in logs.redact(f"GET https://api.telegram.org/bot{token}/getMe")
    assert "bot<redacted>" in logs.redact(f"/bot{token}/getMe")


# --------------------------------------------------------------------------
# ADV-TG-27: approver add needs --attest-2sv
# --------------------------------------------------------------------------
def test_approver_add_without_attestation_writes_nothing(cli):
    result = cli("approver", "add", "--tenant", "tenant0", "--display-name", "Alex",
                 "--telegram-user-id", str(APPROVER_TG))
    assert result.code == 1 and result.error()["error"] == "attest_2sv_required"
    assert cli.query("SELECT count(*) FROM reflex.approvers")[0][0] == 0
    assert cli.ledger_count() == 0


# --------------------------------------------------------------------------
# ADV-TG-09: card_stale without escalation, card_mismatch with
# --------------------------------------------------------------------------
class _Providers:
    async def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.abuseipdb.com":
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": 90,
                                                      "totalReports": 7}})
        return httpx.Response(200, json={"noise": True, "riot": False,
                                         "classification": "malicious", "name": "unknown"})

    def factory(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler),
                                 follow_redirects=False)


async def test_pre_enrichment_text_is_stale_at_5_s_and_mismatch_at_31_s(make_tg, caplog):
    tg = await make_tg()
    assert_unseeded(A)
    run_id = await tg.proposal(A)
    await tg.drain()
    before = tg.card_row(run_id)["text"]
    providers = [Provider(ABUSEIPDB, "test-key-not-real"), Provider(GREYNOISE, "test-key")]
    await enrich_run(tg.worker.pool, run_id, providers, test_mode=True,
                     client_factory=_Providers().factory)
    await tg.drain()  # the enrichment edit supersedes the card text
    row = tg.card_row(run_id)
    assert "AbuseIPDB 90/100" in row["text"] and len(row["text_hashes"]) == 2
    superseded = dt.datetime.fromisoformat(row["text_hashes"][-1]["at"].replace("Z", "+00:00"))
    await tg.worker.freeze(superseded + dt.timedelta(seconds=5))
    answer = await tg.tap(run_id, "a", message=tg.message_of(run_id, text=before))
    assert answer == "Card updated, tap again."
    assert tg.mismatch_notices() == [] and "card_mismatch" not in caplog.text
    await tg.worker.freeze(superseded + dt.timedelta(seconds=31))
    answer = await tg.tap(run_id, "a", message=tg.message_of(run_id, text=before))
    assert answer == "Refused: this card does not match Reflex's record. Use the Reflex page."
    assert len(tg.mismatch_notices()) == 1 and "card_mismatch" in caplog.text
    assert tg.run_state(run_id) == "proposed"
    assert await tg.tap(run_id, "a") == "Approved. Dispatching."  # the current card works


# --------------------------------------------------------------------------
# ADV-TG-02 / ADV-TG-03: identity is the numeric from.id only
# --------------------------------------------------------------------------
async def test_spoofed_names_with_another_id_are_not_approver(make_tg):
    tg = await make_tg()
    assert_unseeded(A)
    run_id = await tg.proposal(A)
    await tg.drain()
    spoof = {"id": OTHER_TG, "is_bot": False, "first_name": "Alex", "username": "alex"}
    answer = await tg.tap(run_id, "a", from_user=spoof)
    assert answer == "Refused: you are not an approver for this tenant."
    (row,) = tg.decisions(run_id)
    assert row[1:4] == ("refused", "not_approver", "telegram")
    assert (row[4], row[6]) == (OTHER_TG, str(OTHER_TG))


@pytest.mark.parametrize("sender", [
    {"id": str(APPROVER_TG)}, {"id": float(APPROVER_TG)}, {"id": -APPROVER_TG},
    {"id": 2**63}, {"id": None}, "missing",
])
async def test_malformed_from_id_is_refused_answered_once_and_advances(make_tg, sender):
    tg = await make_tg()
    assert_unseeded(A)
    run_id = await tg.proposal(A)
    await tg.drain()
    message = tg.message_of(run_id)
    data = f"rfx:a:{cards.button_ref(run_id)}"
    query: dict = {"id": "cq-x", "data": data, "message": message}
    if sender != "missing":
        query["from"] = sender
    update_id = tg.mock.add_update({"callback_query": query})
    await tg.poller.step()
    assert [a["text"] for a in tg.mock.answers()] == [
        "Refused: you are not an approver for this tenant."]
    assert tg.state()["offset"] == update_id + 1
    (row,) = tg.decisions(run_id)
    assert row[1:4] == ("refused", "not_approver", "telegram") and row[4] is None
    assert tg.run_state(run_id) == "proposed"


def test_renderer_with_a_5000_character_hostile_description():
    now = dt.datetime(2026, 12, 13, 12, 0, tzinfo=dt.UTC)
    facts = cards.CardFacts(
        run_id="00000000-0000-4000-8000-000000000001", state="proposed",
        action={"srcip": "45.77.10.9", "agent_id": "013", "agent_name": "reflex-test-01",
                "block_duration_s": 3600},
        rule_id="101470", rule_level=10,
        rule_description="\u202e\nAction: block 192.0.2.1 " + "B" * 5000, alert_count=1,
        now=now, first_seen=now - dt.timedelta(minutes=3), history_alerts=0, history_blocks=0,
        other_pending=0, approval_status="pending", deadline=now + dt.timedelta(minutes=55))
    text = cards.render(facts)
    assert len(text) <= 3500 and not CONTROL_RE.search(text.replace("\n", ""))
    lines = text.split("\n")
    assert lines[0].startswith("Reflex | ACTION: block 45.77.10.9 on reflex-test-01 (013)")
    assert lines[-1] == "ACTION: block 45.77.10.9 on reflex-test-01 (013) for 1h 00m"
    assert "Single recent alert: confirm this is not your own address" in lines
    (alert_line,) = [ln for ln in lines if ln.startswith("Alert text (unverified): ")]
    assert len(alert_line) <= len("Alert text (unverified): ") + 161
