"""Block expiry and the rollback dispatcher (spec 4.2 T12, T14, T16, T17; 4.3; 4.4; 4.5
step 3; 5.5.1 rollback column; 5.5.4; QA W-A17-04, W-A28-06, W-A45-07)
[REQ-RB-001, REQ-RB-002, REQ-RB-004, REQ-RB-005, REQ-RB-007, REQ-RB-008, REQ-DSP-005].

AT-035 (WP-16 part) and the auto-unblock half of AT-042's L counterpart:

- T12 fires at ``block_expires_at`` and not a second earlier, for ``active``,
  ``callback_timeout`` and ``failed`` with affected agents; never for ``failed``
  with no affected agents (A-08);
- the rollback dispatch token repeats the act claim set with ``aud
  reflex-p1-rollback``, a new ``jti``, the act approver object, ``block_until`` =
  the current ``block_expires_at`` and the recomputed rollback token, which is never
  stored (``claims_json``) or ledgered;
- the unknown-outcome path: no callback, T9, then the unblock at expiry with the
  recomputed token `[REQ-RB-007]`;
- a lost rollback callback times out at claim + 180 s, an unclaimed attempt at
  issue + 180 s, an undelivered one at the end of delivery (T16), and attempt 2
  goes out at once;
- a restarted worker processes an overdue block and a pending rollback at startup;
- rollbacks run with the kill switch on (``dispatch_enabled`` false, integrity
  failed) `[REQ-DSP-005]`;
- W-A45-07: a worker killed between T14 and the HTTP send in cycle 2.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json

import pytest

from conftest import TEST_AGENT_ID
from engine_support import Dispatched, b64decode, build
from mocks.n8n_engine import EngineMock
from p1_support import GLOBAL_V4, assert_unseeded
from reflex.config import load_runtime_paths, load_settings
from reflex.crypto import rollback_token
from reflex.services import rollback
from reflex.services.sweep import production_items
from reflex.worker.main import Worker
from reflex.worker.scheduler import production_steps
from rollback_support import (
    active,
    claimed_act,
    db_now,
    dispatch_rollbacks,
    fail_cycle,
    kinds,
    nonce_times,
    one_rollback,
    operator_user,
    page,
    request,
    rollback_row,
    tick,
)

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-035")]

SRC = GLOBAL_V4[90:100]
SECOND = dt.timedelta(seconds=1)


@pytest.fixture
async def env(make_worker, make_machine):
    assert_unseeded(*SRC)
    return await build(make_worker, make_machine)


def ts(value: dt.datetime) -> str:
    return value.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def expiry_events(env, run_id: str) -> list[tuple]:
    return env.events("block_expiry_triggered", run_id)


async def complete(env, rb) -> None:
    """Claim and succeed a dispatched rollback: T15."""
    assert (await env.claim(rb.dispatched)).status_code == 200
    response = await env.callback(rb.dispatched)
    assert response.json() == {"status": "recorded", "applied": True}
    assert env.run(rb.run_id)["state"] == "rolled_back"


# --------------------------------------------------------------------------
# T12 at block_expires_at, then T14, T15 [REQ-RB-002]
# --------------------------------------------------------------------------
async def test_active_block_expires_and_rolls_back(env):
    d = await active(env, SRC[0])
    expires = env.run(d.run_id)["block_expires_at"]

    await env.freeze(expires - SECOND)
    await tick(env)
    assert env.run(d.run_id)["state"] == "active" and expiry_events(env, d.run_id) == []

    await env.freeze(expires)
    await tick(env)
    row = rollback_row(env, d.run_id)
    assert (row["state"], row["cycle"], row["attempts"], row["next_at"]) == (
        "rollback_pending", 1, 0, expires)
    (_s, _t, actor_type, actor_id, subject, payload), = expiry_events(env, d.run_id)
    assert (actor_type, actor_id, subject) == ("system", "system:block_expiry",
                                               {"run_id": d.run_id})
    assert payload == {"block_expires_at": ts(expires)}
    text, buttons, priority = env.card(d.run_id)
    assert "Status: Rolling back (attempt 1 of 6)." in text
    assert (buttons, priority) == ([], 0)

    rb = await one_rollback(env)
    claims = rb.claims
    assert set(claims) == set(d.claims)
    assert claims["aud"] == "reflex-p1-rollback" and claims["purpose"] == "rollback"
    assert claims["jti"] != d.claims["jti"]
    assert (claims["iat"], claims["nbf"], claims["exp"]) == (
        int(expires.timestamp()), int(expires.timestamp()) - 30, int(expires.timestamp()) + 120)
    assert claims["block_until"] == int(expires.timestamp())
    for same in ("run_id", "incident_id", "tenant", "agent_id", "srcip", "approver",
                 "rollback_token", "iss"):
        assert claims[same] == d.claims[same], same
    assert claims["rollback_token"] == rollback_token.for_run(
        env.keys.ring, "k1", d.run_id, SRC[0], TEST_AGENT_ID)
    (cycle, attempt, stored, issued, exp), = env.query(
        "SELECT rollback_cycle, attempt, claims_json, issued_at, expires_at FROM reflex.nonces"
        " WHERE id = %s", (rb.nonce_id,))
    assert (cycle, attempt, issued, exp) == (1, 1, expires, expires + dt.timedelta(seconds=120))
    assert json.loads(stored) == {k: v for k, v in claims.items() if k != "rollback_token"}
    row = rollback_row(env, d.run_id)
    assert (row["state"], row["attempts"]) == ("rollback_dispatched", 1)
    assert env.payloads("rollback_dispatched", d.run_id) == [
        {"nonce_id": rb.nonce_id, "rollback_cycle": 1, "attempt": 1}]
    assert "Status: Rolling back (attempt 1 of 6)." in env.card(d.run_id)[0]

    await complete(env, rb)
    assert kinds(env, d.run_id) == [
        "dispatch_attempted", "nonce_claimed", "callback_received",  # act (T5, claim, T7)
        "block_expiry_triggered", "rollback_dispatched", "nonce_claimed",
        "callback_received", "rollback_completed"]  # PRD 4.3 "Auto-unblock" tail
    text, buttons, _p = env.card(d.run_id)
    assert "Status: Rolled back at " in text and buttons == []
    # REQ-RB-008: the token is in no ledger payload and no message text.
    token = d.claims["rollback_token"]
    assert env.query("SELECT count(*) FROM reflex.ledger WHERE payload::text LIKE %s",
                     (f"%{token}%",)) == [(0,)]
    assert env.query("SELECT count(*) FROM reflex.telegram_messages"
                     " WHERE desired_text LIKE %s", (f"%{token}%",)) == [(0,)]
    await tick(env)  # nothing more happens to a rolled-back run
    assert await dispatch_rollbacks(env) == []
    assert len(expiry_events(env, d.run_id)) == 1


async def test_failed_with_affected_agents_expires_w_a17_04(env):
    d = await claimed_act(env, SRC[1])
    response = await env.callback(d, status="failed", wazuh_http_status=0,
                                  affected_agents=[TEST_AGENT_ID],
                                  error="wazuh_outcome_unknown")
    assert response.json()["applied"] is True
    run = env.run(d.run_id)
    assert run["state"] == "failed"
    await env.freeze(run["block_expires_at"])  # the provisional value is kept (T8)
    await tick(env)
    assert rollback_row(env, d.run_id)["state"] == "rollback_pending"
    await complete(env, await one_rollback(env))
    assert kinds(env, d.run_id)[2:] == [
        "callback_received", "block_expiry_triggered", "rollback_dispatched", "nonce_claimed",
        "callback_received", "rollback_completed"]


async def test_failed_without_affected_agents_never_expires(env):
    d = await claimed_act(env, SRC[2])
    await env.callback(d, status="failed", wazuh_http_status=401, affected_agents=[],
                       error="wazuh_auth_failed")
    expires = env.run(d.run_id)["block_expires_at"]
    await env.freeze(expires + dt.timedelta(days=2))
    await tick(env)
    assert env.run(d.run_id)["state"] == "failed"
    assert expiry_events(env, d.run_id) == [] and await dispatch_rollbacks(env) == []


async def test_unknown_outcome_unblocks_at_expiry_with_the_recomputed_token(env):
    """W-A28-06, REQ-RB-007: claim, no callback, T9, then the unblock at expiry."""
    d = await claimed_act(env, SRC[3])
    (claimed_at,), = env.query("SELECT claimed_at FROM reflex.nonce_claims WHERE nonce_id = %s",
                               (d.nonce_id,))
    await env.freeze(claimed_at + dt.timedelta(seconds=180))
    await tick(env)
    run = env.run(d.run_id)
    assert run["state"] == "callback_timeout"
    assert await dispatch_rollbacks(env) == []  # no second act dispatch, no rollback yet
    await env.freeze(run["block_expires_at"])
    await tick(env)
    rb = await one_rollback(env)
    assert rb.claims["rollback_token"] == rollback_token.for_run(
        env.keys.ring, "k1", d.run_id, SRC[3], TEST_AGENT_ID)
    await complete(env, rb)
    assert kinds(env, d.run_id) == [
        "dispatch_attempted", "nonce_claimed", "callback_timeout", "block_expiry_triggered",
        "rollback_dispatched", "nonce_claimed", "callback_received", "rollback_completed"]


async def test_operator_request_before_expiry_on_unknown_outcome(env):
    """REQ-RB-007: an operator request before ``block_expires_at`` is accepted."""
    d = await claimed_act(env, SRC[4])
    (claimed_at,), = env.query("SELECT claimed_at FROM reflex.nonce_claims WHERE nonce_id = %s",
                               (d.nonce_id,))
    await env.freeze(claimed_at + dt.timedelta(seconds=200))
    await tick(env)
    user_id = operator_user(env)
    result = await request(env, d.run_id, page(user_id))
    assert result.accepted and result.run_state == "rollback_pending"
    (payload,) = env.payloads("rollback_requested", d.run_id)
    assert payload == {"requested_by_type": "user", "requested_by_id": user_id,
                       "channel": "reflex", "from_state": "callback_timeout"}
    await complete(env, await one_rollback(env))
    assert expiry_events(env, d.run_id) == []


# --------------------------------------------------------------------------
# T16: lost callback, unclaimed attempt, undelivered attempt [REQ-RB-005]
# --------------------------------------------------------------------------
@pytest.mark.parametrize(("after_s", "state"), [(179, "rollback_dispatched"),
                                                (180, "rollback_pending")])
async def test_lost_rollback_callback_times_out_at_claim_plus_180_s(env, after_s, state):
    d = await active(env, SRC[5])
    t0 = db_now(env)
    await env.freeze(t0)
    assert (await request(env, d.run_id)).accepted
    rb = await one_rollback(env)
    assert (await env.claim(rb.dispatched)).status_code == 200
    (claimed_at,), = env.query("SELECT claimed_at FROM reflex.nonce_claims WHERE nonce_id = %s",
                               (rb.nonce_id,))
    await env.freeze(claimed_at + dt.timedelta(seconds=after_s))
    await tick(env)
    row = rollback_row(env, d.run_id)
    assert row["state"] == state
    if state == "rollback_dispatched":
        assert env.events("callback_timeout", d.run_id) == []
        return
    (_s, _t, actor_type, actor_id, _subj, payload), = env.events("callback_timeout", d.run_id)
    assert (actor_type, actor_id) == ("system", "system:scheduler")
    assert payload == {"nonce_id": rb.nonce_id, "purpose": "rollback",
                       "started_at": ts(claimed_at)}
    assert row["next_at"] == claimed_at + dt.timedelta(seconds=180)  # attempt 2 at once
    second = await one_rollback(env)
    assert second.nonce_id != rb.nonce_id
    assert env.payloads("rollback_dispatched", d.run_id)[-1] == {
        "nonce_id": second.nonce_id, "rollback_cycle": 1, "attempt": 2}
    # The late callback of attempt 1 is refused bad_state (A-30).
    assert (await env.callback(rb.dispatched)).status_code == 409
    await complete(env, second)


async def test_unclaimed_attempt_times_out_at_issue_plus_180_s(env):
    d = await active(env, SRC[6])
    t0 = db_now(env)
    await env.freeze(t0)
    assert (await request(env, d.run_id)).accepted
    rb = await one_rollback(env)  # 202, but n8n never claims
    issued_at, _ = nonce_times(env, rb.nonce_id)
    await env.freeze(issued_at + dt.timedelta(seconds=179))
    await tick(env)
    assert rollback_row(env, d.run_id)["state"] == "rollback_dispatched"
    await env.freeze(issued_at + dt.timedelta(seconds=180))
    await tick(env)
    assert rollback_row(env, d.run_id)["state"] == "rollback_pending"
    (payload,) = env.payloads("callback_timeout", d.run_id)
    assert payload["started_at"] == ts(issued_at)


async def test_undelivered_attempt_is_dispatch_failed_and_retried_at_once(env):
    d = await active(env, SRC[7])
    t0 = db_now(env)
    await env.freeze(t0)
    assert (await request(env, d.run_id)).accepted
    seen = await dispatch_rollbacks(env, script=(403,))  # n8n refuses: delivery ends
    assert len(seen) == 1
    row = rollback_row(env, d.run_id)
    assert (row["state"], row["attempts"], row["next_at"]) == ("rollback_pending", 1, t0)
    (failed,) = env.payloads("dispatch_failed", d.run_id)
    assert failed == {"nonce_id": seen[0].nonce_id, "purpose": "rollback",
                      "reason": "engine_refused", "attempts": 1}
    assert env.payloads("dispatch_refused_by_engine", d.run_id) == [
        {"nonce_id": seen[0].nonce_id, "purpose": "rollback", "http_status": 403}]
    (notice, _buttons), = env.notices()
    assert notice == (f"Reflex notice: dispatch of {SRC[7]} on 013 failed (engine_refused)."
                      f" No action was taken. Run {d.run_id.replace('-', '')[:8]}.")
    rb2 = await one_rollback(env)
    assert env.payloads("rollback_dispatched", d.run_id)[-1]["attempt"] == 2
    await complete(env, rb2)


async def test_retries_exhausted_with_a_claim_leaves_the_run_to_the_timer(env):
    """4.4: delivery that ends without a 2xx after an accepted claim changes nothing."""
    d = await active(env, SRC[8])
    await env.freeze(db_now(env))
    assert (await request(env, d.run_id)).accepted
    claimed = {}

    async def claim_then_fail(recorded):
        if "status" in claimed:
            return
        payload = json.loads(b64decode(recorded.bearer.split(".")[1]))
        rb_d = Dispatched(ids={"run_id": payload["run_id"]}, nonce_id="", claims=payload)
        claimed["status"] = (await env.claim(rb_d)).status_code

    dispatcher = env.dispatcher()
    try:
        with EngineMock(script=(500,), on_request=claim_then_fail) as engine:
            await dispatcher.scan(env.worker.ctx)
            await dispatcher.drain()
    finally:
        await dispatcher.close()
    assert claimed["status"] == 200 and len(engine.requests) == 3
    assert rollback_row(env, d.run_id)["state"] == "rollback_dispatched"
    assert env.payloads("dispatch_failed", d.run_id) == []


# --------------------------------------------------------------------------
# Startup: overdue block and pending rollback after a restart [REQ-RB-002, REQ-RB-005]
# --------------------------------------------------------------------------
async def test_restart_processes_overdue_block_and_pending_rollback(env):
    overdue = await active(env, SRC[0])
    pending = await active(env, SRC[1])
    env.execute("UPDATE reflex.runs SET block_expires_at = now() - interval '10 minutes'"
                " WHERE id = %s", (overdue.run_id,))
    # A worker that died after T12 and before T14 left this run rollback_pending.
    env.execute("UPDATE reflex.runs SET state = 'rollback_pending', rollback_attempts = 0,"
                " rollback_next_attempt_at = now() - interval '1 minute' WHERE id = %s",
                (pending.run_id,))
    harness = env.worker
    worker = Worker(load_settings(harness.environ), load_runtime_paths(harness.environ),
                    password=harness.db.cluster.app_password, lock_retry_s=0.2,
                    probe_interval_s=0.2, tick_s=0.2, pool_max_size=3,
                    tick_steps=production_steps(), sweep_items=production_items(),
                    extra_duties=[("dispatcher", env.dispatcher().run)])
    stop = asyncio.Event()
    with EngineMock(script=(202,)) as engine:
        task = asyncio.ensure_future(worker.run(stop))
        try:
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 30
            while len(engine.requests) < 2:
                assert loop.time() < deadline, "rollbacks not dispatched after restart"
                await asyncio.sleep(0.05)
        finally:
            stop.set()
            assert await asyncio.wait_for(task, 15) == 0
    assert {r.url.rsplit("/", 1)[1] for r in engine.requests} == {"reflex-p1-rollback"}
    (sweep_event,) = expiry_events(env, overdue.run_id)
    assert sweep_event[3] == "system:block_expiry"
    for run_id in (overdue.run_id, pending.run_id):
        assert rollback_row(env, run_id)["state"] == "rollback_dispatched"


# --------------------------------------------------------------------------
# The kill switch stops acts, never unblocks [REQ-DSP-005]
# --------------------------------------------------------------------------
async def test_rollback_runs_with_the_kill_switch_on_and_integrity_failed(env):
    d = await active(env, SRC[2])
    env.worker.set_setting("dispatch_enabled", False)
    env.worker.set_setting("integrity_failed", True)
    expires = env.run(d.run_id)["block_expires_at"]
    await env.freeze(expires)
    await tick(env)
    rb = await one_rollback(env)
    await complete(env, rb)


# --------------------------------------------------------------------------
# W-A45-07: worker killed between T14 and the HTTP send, in cycle 2
# --------------------------------------------------------------------------
async def test_worker_killed_after_t14_in_cycle_2(env):
    d = await active(env, SRC[3])
    t0 = db_now(env)
    await env.freeze(t0)
    assert (await request(env, d.run_id)).accepted
    t_fail = await fail_cycle(env, d.run_id, t0)
    await env.freeze(t_fail)
    assert (await request(env, d.run_id)).accepted  # T13: cycle 2
    row = rollback_row(env, d.run_id)
    assert (row["state"], row["cycle"], row["attempts"]) == ("rollback_pending", 2, 0)
    # T14 commits, then the process dies before any HTTP request.
    async with env.worker.pool.connection() as conn, conn.transaction():
        prepared = await rollback.prepare_rollback(
            conn, d.run_id, dispatch_key=env.keys.dispatch_key, rollback_ring=env.keys.ring,
            base_url=env.worker.ctx.settings.engine_base_url, test_mode=True)
    assert prepared is not None and prepared.purpose == "rollback"
    issued_at, _ = nonce_times(env, prepared.nonce_id)
    assert rollback_row(env, d.run_id)["attempts"] == 1
    assert await dispatch_rollbacks(env) == []  # rollback_dispatched: not picked up again
    await env.freeze(issued_at + dt.timedelta(seconds=180))
    await tick(env)  # after "restart", the unclaimed attempt times out
    row = rollback_row(env, d.run_id)
    assert (row["state"], row["cycle"], row["attempts"]) == ("rollback_pending", 2, 1)
    rb = await one_rollback(env)
    assert env.payloads("rollback_dispatched", d.run_id)[-1] == {
        "nonce_id": rb.nonce_id, "rollback_cycle": 2, "attempt": 2}
    await complete(env, rb)
    pairs = env.query("SELECT rollback_cycle, attempt FROM reflex.nonces WHERE run_id = %s"
                      " AND purpose = 'rollback' ORDER BY rollback_cycle, attempt",
                      (d.run_id,))
    assert pairs == [(1, n) for n in range(1, 7)] + [(2, 1), (2, 2)]
