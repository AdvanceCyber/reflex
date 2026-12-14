"""AT-035 (act part, WP-15): ``POST /api/engine/callback`` and the act callback timeout
(spec 5.7, 5.5.3, 4.2 T7 to T11 and T15 to T17, 4.3, 6.6, 6.7; QA ADV-JWT-01, -03, -14,
-22, ADV-BIND-01 to -06, -09, -11 to -13, -20, -21, W-A17-01) [REQ-CB-001, REQ-CB-002,
REQ-CB-003, REQ-CB-004, REQ-RB-005, REQ-RB-007].

Act cases: a valid callback recorded and applied (T7, block refined to
``completed_at``), replay 409 ``duplicate``, the 401, 403, 409 and 422 cases,
``callback_timeout`` at claim + 180 s (T9) with its notice, a late callback
``late:true`` (T11), act callbacks after a rollback started recorded without
effect (REQ-CB-004), partial failure ``failed`` (T8), the Wazuh-outcome-unknown
callback of A-17, and the ``completed_at`` clamp (A-16).

The callback service also applies rollback callbacks (T15 to T17, 5.7 step 5);
those cases use rollback nonces written as T14 leaves them. AT-035's WP-16 part,
under marker ``wp16``, drives the real rollback dispatcher: the retry schedule end
to end (W-A45-01), ``rollback_failed`` then the manual retry in cycle 2 with no
nonce collision (W-A45-02), superseded and earlier-cycle callbacks and claim
replays (W-A45-03, A-30), ``runs_guard`` on every other cycle change (W-A45-04),
concurrent requests (W-A45-05), cycle 3 (W-A45-06) and the refused second press
(A-51). Block expiry and the rollback timers are in
``tests/scheduler/test_block_expiry.py``.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import secrets
import time

import pytest

from engine_support import CALLBACK_PATH, DROP, build, callback_claims, claim_claims, sign
from p1_support import GLOBAL_V4, assert_unseeded
from reflex.constants import TENANT_ZERO_ID
from reflex.crypto import rollback_token
from reflex.worker.scheduler import Scheduler, production_steps
from rollback_support import (
    active,
    fail_cycle,
    kinds,
    one_rollback,
    operator_user,
    page,
    request,
    rollback_row,
    tick,
)

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-035")]

SRC, OTHER = GLOBAL_V4[50], GLOBAL_V4[51]


@pytest.fixture
async def env(make_worker, make_machine):
    assert_unseeded(SRC, OTHER)
    return await build(make_worker, make_machine)


async def claimed(env, srcip: str = SRC):
    d = await env.dispatched(srcip)
    assert (await env.claim(d)).status_code == 200
    return d


def refused(env, run_id=None) -> list[dict]:
    return env.payloads("callback_refused", run_id)


def ts(value: dt.datetime) -> str:
    return value.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# --------------------------------------------------------------------------
# T7: applied success [REQ-CB-001, REQ-CB-003]
# --------------------------------------------------------------------------
async def test_valid_callback_is_recorded_and_applied(env):
    d = await claimed(env)
    completed = int(time.time()) - 2
    response = await env.callback(d, completed_at=completed)
    assert (response.status_code, response.json()) == (200, {"status": "recorded",
                                                             "applied": True})
    run = env.run(d.run_id)
    start = dt.datetime.fromtimestamp(completed, dt.UTC)
    assert run["state"] == "active"
    assert (run["block_started_at"], run["block_expires_at"]) == (
        start, start + dt.timedelta(seconds=3600))
    assert (run["affected_agents"], run["failed_agents"], run["wazuh_http_status"]) == (
        ["013"], [], 200)
    (receipt,) = env.receipts(d.run_id)
    assert receipt == {"callback_jti": "cb:" + d.jti, "purpose": "act", "status": "succeeded",
                       "wazuh_http_status": 200, "affected_agents": ["013"],
                       "failed_agents": [], "error": "", "completed_at": start,
                       "late": False, "applied": True}
    (_s, _t, actor_type, actor_id, subject, payload), = env.events("callback_received")
    assert (actor_type, actor_id, subject) == ("machine", "engine:k1", {"run_id": d.run_id})
    assert payload == {"nonce_id": d.nonce_id, "purpose": "act", "status": "succeeded",
                       "wazuh_http_status": 200, "affected_agents": "013",
                       "failed_agents": "", "late": 0,
                       "block_expires_at": ts(start + dt.timedelta(seconds=3600))}
    text, buttons, priority = env.card(d.run_id)
    assert "Status: ACTIVE until " in text and priority == 0
    assert [b["action"] for b in buttons] == ["r"]
    assert d.claims["rollback_token"] not in text


async def test_replay_is_duplicate_and_ledgered(env):
    """ADV-BIND-01 and -12: the same nonce never yields a second receipt."""
    d = await claimed(env)
    token = sign(callback_claims(d.claims), env.engine_key)
    assert (await env.post(CALLBACK_PATH, token)).status_code == 200
    replay = await env.post(CALLBACK_PATH, token)
    assert (replay.status_code, replay.json()) == (409, {"error": "callback_refused"})
    again = await env.callback(d, status="failed", affected_agents=[])  # new content, same nonce
    assert again.status_code == 409
    assert [r["reason"] for r in refused(env, d.run_id)] == ["duplicate", "duplicate"]
    assert len(env.receipts(d.run_id)) == 1 and env.run(d.run_id)["state"] == "active"


async def test_unclaimed_nonce_is_refused(env):
    d = await env.dispatched(SRC)
    response = await env.callback(d)
    assert (response.status_code, response.json()) == (409, {"error": "callback_refused"})
    assert refused(env, d.run_id) == [{"nonce_id": d.nonce_id, "purpose": "act",
                                       "reason": "unclaimed"}]
    assert env.receipts(d.run_id) == [] and env.run(d.run_id)["state"] == "dispatched"


async def test_run_and_purpose_mismatch(env):
    a = await claimed(env, SRC)
    b = await claimed(env, OTHER)
    assert (await env.callback(a, run_id=b.run_id)).status_code == 409
    assert (await env.callback(a, purpose="rollback")).status_code == 409
    assert [r["reason"] for r in refused(env, a.run_id)] == ["run_mismatch", "purpose_mismatch"]
    assert env.run(a.run_id)["state"] == "dispatched"


async def test_rollback_token_mismatch_is_422_and_ledgered(env):
    """ADV-BIND-06: a token computed for another run with the same address and agent."""
    a = await claimed(env, SRC)
    b = await env.dispatched(OTHER)
    response = await env.callback(a, rollback_token=b.claims["rollback_token"])
    assert (response.status_code, response.json()) == (422, {"error": "invalid_rollback_token"})
    assert refused(env, a.run_id) == [{"nonce_id": a.nonce_id, "purpose": "act",
                                       "reason": "rollback_token_mismatch"}]
    assert env.receipts(a.run_id) == [] and env.run(a.run_id)["state"] == "dispatched"


async def test_unknown_nonce_follows_a14(env):
    d = await claimed(env)
    stranger = secrets.token_urlsafe(24)
    assert (await env.callback(d, jti="cb:" + stranger, dispatch_jti=DROP)).status_code == 409
    rows = env.query("SELECT tenant_id::text, subject, payload FROM reflex.ledger"
                     " WHERE event_type = 'callback_refused'")
    assert rows == [(TENANT_ZERO_ID, {"run_id": d.run_id},
                     {"nonce_id": "", "purpose": "act", "reason": "unknown_nonce"})]


async def test_act_callback_on_an_active_run_without_its_receipt_is_bad_state(env):
    d = await claimed(env)
    env.execute("UPDATE reflex.runs SET state = 'failed' WHERE id = %s", (d.run_id,))
    assert (await env.callback(d)).status_code == 409
    assert refused(env, d.run_id)[-1]["reason"] == "bad_state"


# --------------------------------------------------------------------------
# Authentication (5.5.5) and content (A-13)
# --------------------------------------------------------------------------
async def test_auth_failures_are_401_and_403_with_no_ledger(env):
    d = await claimed(env)
    none = await env.post(CALLBACK_PATH, None)
    assert (none.status_code, none.headers["www-authenticate"]) == (401, "Bearer")
    base = callback_claims(d.claims)
    for token in (
        sign(base, b"", header={"alg": "none", "typ": "JWT"}).rsplit(".", 1)[0] + ".",
        sign(claim_claims(d.claims), env.engine_key),  # a claim token sent to callback
        sign({**base, "aud": "reflex-engine-claim"}, env.engine_key),
        sign({**base, "iss": "other"}, env.engine_key),
        sign(base, env.keys.dispatch_key),
        sign({**base, "jti": "cb:short"}, env.engine_key),
    ):
        response = await env.post(CALLBACK_PATH, token)
        assert (response.status_code, response.json()) == (403, {"error": "forbidden"})
    assert refused(env) == [] and env.receipts(d.run_id) == []


@pytest.mark.parametrize(("overrides", "fields"), [
    ({"status": "ok"}, ["status"]),
    ({"affected_agents": [f"{n:03d}" for n in range(101)]}, ["affected_agents"]),
    ({"affected_agents": ["8"]}, ["affected_agents"]),
    ({"failed_agents": "013"}, ["failed_agents"]),
    ({"error": "x" * 201}, ["error"]),
    ({"wazuh_http_status": 600}, ["wazuh_http_status"]),
    ({"wazuh_http_status": True}, ["wazuh_http_status"]),
    ({"completed_at": "now"}, ["completed_at"]),
    ({"completed_at": DROP, "error": DROP}, ["error", "completed_at"]),
    ({"rollback_token": "A" * 64}, ["rollback_token"]),  # ADV-BIND-09
    ({"rollback_token": "a" * 63}, ["rollback_token"]),
    ({"run_id": "nope"}, ["run_id"]),
    ({"dispatch_jti": "x" * 32}, ["dispatch_jti"]),
])
async def test_malformed_content_is_422_without_ledger_or_state_change(env, overrides, fields):
    """ADV-JWT-22."""
    d = await claimed(env)
    before = len(env.events())
    response = await env.callback(d, **overrides)
    assert (response.status_code, response.json()) == (
        422, {"error": "invalid_request", "fields": fields})
    assert len(env.events()) == before
    assert env.receipts(d.run_id) == [] and env.run(d.run_id)["state"] == "dispatched"


async def test_body_over_16_kib_is_413(env):
    d = await claimed(env)
    token = sign(callback_claims(d.claims), env.engine_key)
    response = await env.post(CALLBACK_PATH, token, body=b"{" + b" " * 16_384 + b"}")
    assert response.status_code == 413
    assert env.receipts(d.run_id) == []


# --------------------------------------------------------------------------
# T8: failure and partial failure [REQ-CB-003, REQ-RB-007]
# --------------------------------------------------------------------------
async def test_partial_failure_is_failed_and_roll_back_follows_affected_agents(env):
    """ADV-BIND-21: ``succeeded`` without the run's agent is T8."""
    d = await claimed(env)
    provisional = env.run(d.run_id)["block_expires_at"]
    response = await env.callback(d, affected_agents=["014"], failed_agents=["013"])
    assert response.json() == {"status": "recorded", "applied": True}
    run = env.run(d.run_id)
    assert (run["state"], run["affected_agents"], run["failed_agents"]) == (
        "failed", ["014"], ["013"])
    assert run["block_expires_at"] == provisional and run["block_started_at"] is None
    text, buttons, _p = env.card(d.run_id)
    assert "Engine reported failure (Wazuh HTTP 200). Affected agents: 014." in text
    assert [b["action"] for b in buttons] == ["r"]
    (payload,) = env.payloads("callback_received", d.run_id)
    assert payload["block_expires_at"] == "" and payload["status"] == "succeeded"


async def test_failed_with_no_affected_agents_is_terminal_without_buttons(env):
    d = await claimed(env)
    await env.callback(d, status="failed", wazuh_http_status=401, affected_agents=[],
                       error="wazuh_auth_failed")
    run = env.run(d.run_id)
    assert (run["state"], run["affected_agents"], run["wazuh_http_status"]) == (
        "failed", [], 401)
    _text, buttons, _p = env.card(d.run_id)
    assert buttons == []


async def test_wazuh_outcome_unknown_stays_roll_back_able(env):
    """W-A17-01 (Reflex side): ``failed``, ``wazuh_http_status 0``, the agent listed."""
    d = await claimed(env)
    provisional = env.run(d.run_id)["block_expires_at"]
    response = await env.callback(d, status="failed", wazuh_http_status=0,
                                  affected_agents=["013"], error="wazuh_outcome_unknown")
    assert response.status_code == 200
    run = env.run(d.run_id)
    assert (run["state"], run["affected_agents"], run["block_expires_at"]) == (
        "failed", ["013"], provisional)
    _text, buttons, _p = env.card(d.run_id)
    assert [b["action"] for b in buttons] == ["r"]
    (payload,) = env.payloads("callback_received", d.run_id)
    assert (payload["status"], payload["wazuh_http_status"], payload["late"]) == ("failed", 0, 0)


# --------------------------------------------------------------------------
# completed_at clamp (A-16, ADV-BIND-20)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("shift_s", [-3600, 3600])
async def test_completed_at_outside_the_window_uses_now(env, caplog, shift_s):
    d = await claimed(env)
    caplog.set_level(logging.WARNING, logger="reflex.callback")
    before = env.worker.db_now()
    await env.callback(d, completed_at=int(time.time()) + shift_s)
    after = env.worker.db_now()
    run = env.run(d.run_id)
    assert before <= run["block_started_at"] <= after
    assert run["block_expires_at"] == run["block_started_at"] + dt.timedelta(seconds=3600)
    assert [r for r in caplog.records if getattr(r, "event", "") == "completed_at_clamped"]
    (receipt,) = env.receipts(d.run_id)  # the receipt keeps the value n8n sent
    assert abs((receipt["completed_at"] - before).total_seconds() - shift_s) < 5


async def test_completed_at_just_inside_the_window_is_kept(env):
    d = await claimed(env)
    (claimed_at,), = env.query("SELECT claimed_at FROM reflex.nonce_claims WHERE nonce_id = %s",
                               (d.nonce_id,))
    inside = int(claimed_at.timestamp()) - 29
    await env.callback(d, completed_at=inside)
    assert env.run(d.run_id)["block_started_at"] == dt.datetime.fromtimestamp(inside, dt.UTC)


# --------------------------------------------------------------------------
# T9 and T11: the 180 s callback timer and late callbacks [REQ-CB-002, REQ-CB-004]
# --------------------------------------------------------------------------
async def _tick(env):
    result = await Scheduler(env.worker.ctx, production_steps()).tick()
    assert "callback_timeouts" in result.ran and result.failed == []


@pytest.mark.parametrize(("after_s", "state"), [(179, "dispatched"), (180, "callback_timeout")])
async def test_callback_timeout_at_claim_plus_180_s(env, after_s, state):
    d = await claimed(env)
    (claimed_at,), = env.query("SELECT claimed_at FROM reflex.nonce_claims WHERE nonce_id = %s",
                               (d.nonce_id,))
    await env.worker.freeze(claimed_at + dt.timedelta(seconds=after_s))
    await _tick(env)
    assert env.run(d.run_id)["state"] == state
    events = env.events("callback_timeout", d.run_id)
    if state == "dispatched":
        assert events == [] and env.notices() == []
        return
    (_s, _t, actor_type, actor_id, _subj, payload), = events
    assert (actor_type, actor_id) == ("system", "system:scheduler")
    assert payload == {"nonce_id": d.nonce_id, "purpose": "act", "started_at": ts(claimed_at)}
    ((notice, notice_buttons),) = env.notices()
    assert notice.startswith("Reflex notice: Outcome unknown: verify on agent 013 for "
                             f"{SRC}. Auto-unblock at ")
    assert [b["action"] for b in notice_buttons] == ["r"]
    text, buttons, priority = env.card(d.run_id)
    assert "Status: Outcome unknown: verify on agent. Auto-unblock at" in text
    assert ([b["action"] for b in buttons], priority) == (["r"], 0)
    await _tick(env)  # idempotent
    assert len(env.events("callback_timeout", d.run_id)) == 1 and len(env.notices()) == 1


async def test_late_callback_after_timeout_is_applied_with_late_flag(env):
    d = await claimed(env)
    (claimed_at,), = env.query("SELECT claimed_at FROM reflex.nonce_claims WHERE nonce_id = %s",
                               (d.nonce_id,))
    await env.worker.freeze(claimed_at + dt.timedelta(seconds=181))
    await _tick(env)
    assert env.run(d.run_id)["state"] == "callback_timeout"
    response = await env.callback(d)
    assert response.json() == {"status": "recorded", "applied": True}
    assert env.run(d.run_id)["state"] == "active"
    (payload,) = env.payloads("callback_received", d.run_id)
    assert payload["late"] == 1
    assert env.receipts(d.run_id)[0]["late"] is True


@pytest.mark.parametrize("state", ["rollback_pending", "rollback_dispatched", "rolled_back",
                                   "rollback_failed"])
async def test_act_callback_after_a_rollback_started_is_recorded_only(env, state):
    """ADV-BIND-11 [REQ-CB-004]: recorded, ``late``, not applied, state unchanged."""
    d = await claimed(env)
    env.execute("UPDATE reflex.runs SET state = 'callback_timeout' WHERE id = %s", (d.run_id,))
    env.execute("UPDATE reflex.runs SET state = 'rollback_pending',"
                " rollback_next_attempt_at = now() WHERE id = %s", (d.run_id,))
    path = {"rollback_pending": [], "rollback_dispatched": ["rollback_dispatched"],
            "rolled_back": ["rollback_dispatched", "rolled_back"],
            "rollback_failed": ["rollback_dispatched", "rollback_failed"]}[state]
    for step in path:
        env.execute("UPDATE reflex.runs SET state = %s, rollback_attempts = 6 WHERE id = %s",
                    (step, d.run_id))
    card_before = env.card(d.run_id)
    response = await env.callback(d)
    assert response.json() == {"status": "recorded", "applied": False}
    assert env.run(d.run_id)["state"] == state
    (receipt,) = env.receipts(d.run_id)
    assert (receipt["late"], receipt["applied"]) == (True, False)
    (payload,) = env.payloads("callback_received", d.run_id)
    assert (payload["late"], payload["block_expires_at"]) == (1, "")
    assert env.card(d.run_id) == card_before


# --------------------------------------------------------------------------
# Rollback callbacks (5.7 step 5: T15, T16, T17; A-30) [REQ-RB-005, REQ-RB-006]
# --------------------------------------------------------------------------
async def test_rollback_success_is_rolled_back_with_rollback_completed(env):
    d = await env.dispatched(SRC)
    rb = await env.rollback_dispatched(d, claim=True)
    response = await env.callback(rb)
    assert response.json() == {"status": "recorded", "applied": True}
    assert env.run(d.run_id)["state"] == "rolled_back"
    kinds = [e[1] for e in env.events(run_id=d.run_id)][-2:]
    assert kinds == ["callback_received", "rollback_completed"]
    (completed,) = env.payloads("rollback_completed", d.run_id)
    assert completed == {"nonce_id": rb.nonce_id, "rollback_cycle": 1, "attempt": 1}
    text, buttons, _p = env.card(d.run_id)
    assert "Status: Rolled back at " in text and buttons == []


async def test_rollback_failure_schedules_the_next_attempt(env):
    d = await env.dispatched(SRC)
    # Dispatched before d's rollback is due: from WP-16 on, the dispatcher's scan
    # also picks up due rollback_pending runs.
    e = await env.dispatched(OTHER)
    rb = await env.rollback_dispatched(d, claim=True)  # attempt 1: retry at once
    before = env.worker.db_now()
    await env.callback(rb, status="failed", error="ar_failed")
    run = env.run(d.run_id)
    assert run["state"] == "rollback_pending" and run["rollback_next_attempt_at"] >= before
    assert env.payloads("rollback_failed", d.run_id) == []

    rb3 = await env.rollback_dispatched(e, attempt=3, claim=True)
    (issued_at,), = env.query("SELECT issued_at FROM reflex.nonces WHERE id = %s",
                              (rb3.nonce_id,))
    await env.callback(rb3, status="failed", error="ar_failed")
    assert env.run(e.run_id)["rollback_next_attempt_at"] == issued_at + dt.timedelta(seconds=300)


async def test_sixth_rollback_failure_is_rollback_failed_with_escalation(env):
    d = await env.dispatched(SRC)
    rb = await env.rollback_dispatched(d, attempt=6, claim=True)
    await env.callback(rb, status="failed", error="e" * 150, wazuh_http_status=500)
    run = env.run(d.run_id)
    assert (run["state"], run["state_reason"]) == ("rollback_failed",
                                                   "callback_failed:" + "e" * 100)
    kinds = [e[1] for e in env.events(run_id=d.run_id)][-2:]
    assert kinds == ["callback_received", "rollback_failed"]
    (failed,) = env.payloads("rollback_failed", d.run_id)
    assert failed == {"rollback_cycle": 1, "attempts": 6,
                      "last_reason": "callback_failed:" + "e" * 100}
    ((notice, buttons),) = env.notices()
    assert notice == (f"Reflex notice: ROLLBACK FAILED for {SRC} on agent 013 after 6 attempts."
                      " Check the agent; Roll back retries.")
    assert [b["action"] for b in buttons] == ["r"]
    _text, card_buttons, _p = env.card(d.run_id)
    assert [b["action"] for b in card_buttons] == ["r"]


async def test_rollback_callback_from_an_earlier_cycle_is_bad_state(env):
    """A-30, ADV-BIND-13."""
    d = await env.dispatched(SRC)
    rb = await env.rollback_dispatched(d, attempt=1, nonce_cycle=1, run_cycle=2)
    env.execute("INSERT INTO reflex.nonce_claims (tenant_id, nonce_id, dispatch_jti, claim_jti,"
                " run_id, purpose, outcome) VALUES (%s, %s, %s, %s, %s, 'rollback', 'accepted')",
                (TENANT_ZERO_ID, rb.nonce_id, rb.jti, "claim:" + rb.jti, d.run_id))
    assert (await env.callback(rb)).status_code == 409
    assert refused(env, d.run_id)[-1] == {"nonce_id": rb.nonce_id, "purpose": "rollback",
                                          "reason": "bad_state"}
    assert env.run(d.run_id)["state"] == "rollback_dispatched"


# --------------------------------------------------------------------------
# WP-16: the rollback schedule end to end, rollback cycles and the manual retry
# (W-A45-01 to -06, A-30, A-45, critic N-2) [REQ-RB-003, REQ-RB-005]
# --------------------------------------------------------------------------
@pytest.mark.wp16
async def test_six_failures_then_manual_retry_in_cycle_2(env):
    """W-A45-01, -02, -03, -08: the schedule (attempt 2 at once, 3 to 6 at least 300 s
    after the previous dispatch, probed at 299 s), ``rollback_failed`` with the
    escalation, then T13 to cycle 2 attempt 1 with no nonce collision, claim 200,
    ``rolled_back``; a late cycle-1 callback is ``bad_state`` and a cycle-1 claim replay
    ``duplicate``."""
    d = await active(env, SRC)
    t0 = env.worker.db_now()
    await env.freeze(t0)
    assert (await request(env, d.run_id)).accepted
    t_fail = await fail_cycle(env, d.run_id, t0, probe_early=True, error="ar_failed")
    row = rollback_row(env, d.run_id)
    assert (row["state"], row["cycle"], row["attempts"], row["state_reason"]) == (
        "rollback_failed", 1, 6, "callback_failed:ar_failed")
    assert env.payloads("rollback_failed", d.run_id) == [
        {"rollback_cycle": 1, "attempts": 6, "last_reason": "callback_failed:ar_failed"}]
    escalation = [n for n in env.notices() if "ROLLBACK FAILED" in n[0]]
    assert escalation == [(f"Reflex notice: ROLLBACK FAILED for {SRC} on agent 013 after 6"
                           " attempts. Check the agent; Roll back retries.",
                           escalation[0][1])]
    assert [b["action"] for b in escalation[0][1]] == ["r"]
    issued = [r[0] for r in env.query(
        "SELECT issued_at FROM reflex.nonces WHERE run_id = %s AND purpose = 'rollback'"
        " ORDER BY attempt", (d.run_id,))]
    gaps = [(b - a).total_seconds() for a, b in zip(issued, issued[1:], strict=False)]
    assert gaps[0] == 0 and all(g == 300 for g in gaps[1:]), gaps
    cycle1 = (await dispatch_cycle_nonces(env, d.run_id, 1))[-1]

    await env.freeze(t_fail + dt.timedelta(seconds=5))
    result = await request(env, d.run_id)  # T13 from the escalation's Roll back
    assert result.accepted
    row = rollback_row(env, d.run_id)
    assert (row["state"], row["cycle"], row["attempts"], row["next_at"]) == (
        "rollback_pending", 2, 0, t_fail + dt.timedelta(seconds=5))
    assert env.payloads("rollback_requested", d.run_id)[-1]["from_state"] == "rollback_failed"
    assert "Manual retry 1." in env.card(d.run_id)[0]
    rb = await one_rollback(env)
    assert env.payloads("rollback_dispatched", d.run_id)[-1] == {
        "nonce_id": rb.nonce_id, "rollback_cycle": 2, "attempt": 1}
    assert (await env.claim(rb.dispatched)).status_code == 200

    # A cycle-1 claim replay is duplicate: its nonce was consumed (W-A45-03). The
    # superseded-attempt callback case is the next test.
    assert (await env.claim(cycle1)).status_code == 409
    assert env.payloads("nonce_claim_refused", d.run_id)[-1]["reason"] == "duplicate"

    response = await env.callback(rb.dispatched)
    assert response.json() == {"status": "recorded", "applied": True}
    assert rollback_row(env, d.run_id)["state"] == "rolled_back"
    tail = kinds(env, d.run_id)[3:]
    expected = ["rollback_requested"]
    for _ in range(6):
        expected += ["rollback_dispatched", "nonce_claimed", "callback_received"]
    expected += ["rollback_failed", "rollback_requested", "rollback_dispatched",
                 "nonce_claimed", "nonce_claim_refused", "callback_received",
                 "rollback_completed"]
    # Without the test's one refused replay this is spec 13.8 "Rollback cycle (A-45)".
    assert tail == expected
    pairs = env.query("SELECT rollback_cycle, attempt FROM reflex.nonces WHERE run_id = %s"
                      " AND purpose = 'rollback' ORDER BY rollback_cycle, attempt",
                      (d.run_id,))
    assert pairs == [(1, n) for n in range(1, 7)] + [(2, 1)]


async def dispatch_cycle_nonces(env, run_id: str, cycle: int):
    """The rollback nonces of one cycle as Dispatched objects (claims rebuilt from
    ``claims_json`` plus the recomputed token, as the AT-043 replay driver does)."""
    from engine_support import Dispatched

    rows = env.query("SELECT id::text, claims_json FROM reflex.nonces WHERE run_id = %s"
                     " AND purpose = 'rollback' AND rollback_cycle = %s ORDER BY attempt",
                     (run_id, cycle))
    out = []
    for nonce_id, stored in rows:
        claims = json.loads(stored)
        claims["rollback_token"] = rollback_token.for_run(
            env.keys.ring, "k1", run_id, claims["srcip"], claims["agent_id"])
        out.append(Dispatched(ids={"run_id": run_id}, nonce_id=nonce_id, claims=claims))
    return out


@pytest.mark.wp16
async def test_superseded_attempt_callback_is_bad_state_during_cycle_2(env):
    """W-A45-03: an attempt of cycle 1 that never reported, answering during cycle 2."""
    d = await active(env, SRC)
    t0 = env.worker.db_now()
    await env.freeze(t0)
    assert (await request(env, d.run_id)).accepted
    first = await one_rollback(env)  # attempt 1: claimed, then the callback is lost
    assert (await env.claim(first.dispatched)).status_code == 200
    (claimed_at,), = env.query("SELECT claimed_at FROM reflex.nonce_claims WHERE nonce_id = %s",
                               (first.nonce_id,))
    await env.freeze(claimed_at + dt.timedelta(seconds=180))
    await tick(env)
    assert rollback_row(env, d.run_id)["state"] == "rollback_pending"
    second = await one_rollback(env)
    response = await env.callback(first.dispatched)  # the lost callback arrives late
    assert response.status_code == 409
    assert refused(env, d.run_id)[-1] == {"nonce_id": first.nonce_id, "purpose": "rollback",
                                          "reason": "bad_state"}
    assert rollback_row(env, d.run_id)["state"] == "rollback_dispatched"
    assert (await env.claim(second.dispatched)).status_code == 200
    assert (await env.callback(second.dispatched)).json()["applied"] is True


@pytest.mark.wp16
async def test_cycle_2_failing_too_allows_cycle_3(env):
    """W-A45-06: no cap on manual cycles; every (run, purpose, cycle, attempt) unique."""
    d = await active(env, SRC)
    now = env.worker.db_now()
    for cycle in (1, 2):
        await env.freeze(now)
        assert (await request(env, d.run_id)).accepted
        now = await fail_cycle(env, d.run_id, now) + dt.timedelta(seconds=1)
        assert rollback_row(env, d.run_id)["cycle"] == cycle
    await env.freeze(now)
    assert (await request(env, d.run_id)).accepted
    assert rollback_row(env, d.run_id)["cycle"] == 3
    rb = await one_rollback(env)
    assert (rb.claims["purpose"], env.payloads("rollback_dispatched", d.run_id)[-1]) == (
        "rollback", {"nonce_id": rb.nonce_id, "rollback_cycle": 3, "attempt": 1})
    assert env.query("SELECT count(*), count(DISTINCT (rollback_cycle, attempt))"
                     " FROM reflex.nonces WHERE run_id = %s AND purpose = 'rollback'",
                     (d.run_id,)) == [(13, 13)]
    assert [p["rollback_cycle"] for p in env.payloads("rollback_failed", d.run_id)] == [1, 2]


@pytest.mark.wp16
@pytest.mark.parametrize("statement", [
    "UPDATE reflex.runs SET rollback_cycle = 2 WHERE id = %s",
    "UPDATE reflex.runs SET rollback_cycle = rollback_cycle - 1 WHERE id = %s",
    "UPDATE reflex.runs SET rollback_cycle = 3 WHERE id = %s",
    "UPDATE reflex.runs SET rollback_cycle = 1 WHERE id = %s",
])
async def test_runs_guard_rejects_any_other_cycle_change(env, statement):
    """W-A45-04 as ``reflex_app``: only the single-statement T13 may change the cycle."""
    import psycopg

    d = await active(env, SRC)
    await env.freeze(env.worker.db_now())
    assert (await request(env, d.run_id)).accepted
    await fail_cycle(env, d.run_id, env.worker.db_now())
    if "= 1 " in statement or "- 1" in statement:  # first reach cycle 2 legitimately
        assert (await request(env, d.run_id)).accepted
        assert rollback_row(env, d.run_id)["cycle"] == 2
    async with env.worker.pool.connection() as conn:
        with pytest.raises(psycopg.errors.RaiseException, match="rollback_cycle_change"):
            async with conn.transaction():
                await conn.execute(statement, (d.run_id,))


@pytest.mark.wp16
async def test_two_statement_t13_is_rejected_and_t12_keeps_cycle_1(env):
    import psycopg

    d = await active(env, SRC)
    await env.freeze(env.worker.db_now())
    assert (await request(env, d.run_id)).accepted
    assert rollback_row(env, d.run_id)["cycle"] == 1  # T12 left it alone
    await fail_cycle(env, d.run_id, env.worker.db_now())
    async with env.worker.pool.connection() as conn:
        with pytest.raises(psycopg.errors.RaiseException, match="rollback_cycle_change"):
            async with conn.transaction():
                await conn.execute("UPDATE reflex.runs SET state = 'rollback_pending',"
                                   " rollback_attempts = 0, rollback_next_attempt_at = now()"
                                   " WHERE id = %s", (d.run_id,))
                await conn.execute("UPDATE reflex.runs SET rollback_cycle = 2 WHERE id = %s",
                                   (d.run_id,))
    assert rollback_row(env, d.run_id)["state"] == "rollback_failed"


@pytest.mark.wp16
async def test_concurrent_requests_on_rollback_failed_make_one_t13(env):
    """W-A45-05: Telegram and the page at the same instant: one T13, one invalid_state."""
    import asyncio

    d = await active(env, SRC)
    await env.freeze(env.worker.db_now())
    assert (await request(env, d.run_id)).accepted
    await fail_cycle(env, d.run_id, env.worker.db_now())
    user_id = operator_user(env)
    results = await asyncio.gather(request(env, d.run_id),
                                   request(env, d.run_id, page(user_id)))
    assert sorted(r.outcome for r in results) == ["accepted", "refused"]
    (refusal,) = [r for r in results if not r.accepted]
    assert refusal.reason == "invalid_state"
    assert rollback_row(env, d.run_id)["cycle"] == 2
    assert len(env.payloads("rollback_requested", d.run_id)) == 2  # cycle 1 + this one
    assert [p["reason"] for p in env.payloads("decision_refused", d.run_id)] == [
        "invalid_state"]


@pytest.mark.wp16
async def test_second_press_on_a_rolled_back_run_is_refused(env):
    """REQ-RB-005 / A-51: one successful rollback per run; the second press is refused."""
    d = await active(env, SRC)
    await env.freeze(env.worker.db_now())
    assert (await request(env, d.run_id)).accepted
    again = await request(env, d.run_id)  # while rolling back
    assert (again.outcome, again.reason) == ("refused", "invalid_state")
    rb = await one_rollback(env)
    assert (await env.claim(rb.dispatched)).status_code == 200
    assert (await env.callback(rb.dispatched)).json()["applied"] is True
    late = await request(env, d.run_id)
    assert (late.reason, late.run_state) == ("invalid_state", "rolled_back")
    refusals = env.payloads("decision_refused", d.run_id)
    assert [(p["decision"], p["reason"], p["channel"]) for p in refusals] == [
        ("rollback", "invalid_state", "telegram")] * 2
    rows = env.query("SELECT decision, outcome, reason, channel FROM reflex.decisions"
                     " WHERE run_id = %s ORDER BY decided_at, id", (d.run_id,))
    assert sorted(rows, key=lambda r: r[1]) == sorted([
        ("rollback", "accepted", None, "telegram"),
        ("rollback", "refused", "invalid_state", "telegram"),
        ("rollback", "refused", "invalid_state", "telegram")], key=lambda r: r[1])
    assert len(env.payloads("rollback_completed", d.run_id)) == 1
