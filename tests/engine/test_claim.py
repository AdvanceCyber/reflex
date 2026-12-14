"""AT-034: ``POST /api/engine/claim`` (spec 5.6, 5.5.3, 5.5.5, 4.3; QA ADV-JWT-01, -03 to
-05, -14, -15, -19, -21, -23, -24, ADV-BIND-03 to -06, -14 to -18, ADV-KS-01, -02)
[REQ-DSP-007, REQ-DSP-005, REQ-SEC-003, REQ-SEC-004, REQ-RB-004, REQ-DSP-004,
REQ-DSP-008, REQ-CISO-005].

Every claim echoes a nonce and rollback token the real dispatcher sent to the
respx engine mock. Covered: the first claim (200, ``claimed_at`` in database
time, ``nonce_claimed``); duplicate, refused-claim replay, expiry boundary,
denied, expired and after-deadline approvals, deactivated approver, the 300 s
claim freshness, the kill switch (including ``integrity_failed`` and the
test-agent gate with ``dispatch_enabled`` forced true), revalidation, token,
run and purpose mismatches and an unknown nonce (each 409 with its reason in
the ledger); 401 without a header; the 403 token cases; malformed custom claims
(403, A-13); the 16 KiB cap and an ignored body; a rollback claim under the kill
switch; the rollback cycle and attempt check; forged-token log sampling; and the
races of ADV-BIND-18 over 200 iterations per order.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import logging
import secrets

import pytest

from conftest import TEST_AGENT_ID
from engine_support import (
    CALLBACK_PATH,
    CLAIM_PATH,
    DROP,
    build,
    callback_claims,
    claim_claims,
    sign,
    times,
)
from p1_support import GLOBAL_V4, assert_unseeded, set_setting
from reflex.constants import TENANT_ZERO_ID
from reflex.crypto import rollback_token
from reflex.services import dispatch

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-034")]

SRC, OTHER = GLOBAL_V4[40], GLOBAL_V4[41]
RACE_ITERATIONS = 200  # per order (AT-034, ADV-BIND-18)


@pytest.fixture
async def env(make_worker, make_machine):
    assert_unseeded(SRC, OTHER)
    return await build(make_worker, make_machine)


def refusals(env, run_id=None) -> list[dict]:
    return env.payloads("nonce_claim_refused", run_id)


# --------------------------------------------------------------------------
# The first claim
# --------------------------------------------------------------------------
async def test_first_claim_is_accepted_with_claimed_at(env):
    d = await env.dispatched(SRC)
    before = env.worker.db_now()
    response = await env.claim(d)
    assert (response.status_code, response.json()) == (200, {"status": "claimed"})
    ((outcome, reason, claimed_at),) = env.claims_rows(d.nonce_id)
    assert (outcome, reason) == ("accepted", None)
    assert claimed_at >= before
    (_seq, _t, actor_type, actor_id, subject, payload), = env.events("nonce_claimed")
    assert (actor_type, actor_id, subject) == ("machine", "engine:k1", {"run_id": d.run_id})
    assert payload["nonce_id"] == d.nonce_id and payload["purpose"] == "act"
    assert dt.datetime.fromisoformat(payload["claimed_at"].replace("Z", "+00:00")) == claimed_at
    assert env.run(d.run_id)["state"] == "dispatched"
    assert env.machine.ctx.sampler.kids_used() == {("engine", "k1"): 1}
    assert refusals(env) == []


async def test_duplicate_claim_is_refused(env):
    d = await env.dispatched(SRC)
    token = sign(claim_claims(d.claims), env.engine_key)
    assert (await env.post(CLAIM_PATH, token)).status_code == 200
    second = await env.post(CLAIM_PATH, token)
    assert (second.status_code, second.json()) == (409, {"error": "claim_refused"})
    assert [r["reason"] for r in refusals(env, d.run_id)] == ["duplicate"]
    assert len(env.claims_rows(d.nonce_id)) == 1
    assert len(env.events("nonce_claimed")) == 1


async def test_refused_first_claim_consumes_the_nonce(env):
    d = await env.dispatched(SRC)
    set_setting_now(env, "dispatch_enabled", False)
    assert (await env.claim(d)).status_code == 409
    set_setting_now(env, "dispatch_enabled", True)
    assert (await env.claim(d)).status_code == 409
    assert [r["reason"] for r in refusals(env, d.run_id)] == ["dispatch_disabled", "duplicate"]
    (row,) = env.claims_rows(d.nonce_id)
    assert row[:2] == ("refused", "dispatch_disabled")


def set_setting_now(env, key, value) -> None:
    with env.super() as conn:
        set_setting(conn, key, value)


# --------------------------------------------------------------------------
# Re-checks in database time (5.6 table)
# --------------------------------------------------------------------------
@pytest.mark.parametrize(("offset_s", "status"), [(-1, 200), (0, 409)])
async def test_nonce_expiry_boundary(env, offset_s, status):
    d = await env.dispatched(SRC)
    (expires_at,), = env.query("SELECT expires_at FROM reflex.nonces WHERE id = %s",
                               (d.nonce_id,))
    await env.machine.freeze(expires_at + dt.timedelta(seconds=offset_s))
    assert (await env.claim(d)).status_code == status
    if status == 409:
        assert [r["reason"] for r in refusals(env, d.run_id)] == ["nonce_expired"]


def _approval(env, run_id: str, sql_set: str, params: tuple = ()) -> None:
    env.execute(f"UPDATE reflex.approvals SET {sql_set} WHERE run_id = %s",
                (*params, run_id))


@pytest.mark.parametrize(("change", "reason"), [
    (lambda env, d: _approval(env, d.run_id, "status = 'denied'"), "not_approved"),
    (lambda env, d: _approval(env, d.run_id, "status = 'expired'"), "not_approved"),
    (lambda env, d: _approval(env, d.run_id, "deadline = decided_at"), "decided_after_deadline"),
    (lambda env, d: env.execute("UPDATE reflex.approvers SET active = false, deactivated_at = now()"
                                " WHERE id = %s",
                                (d.ids["approver_id"],)), "approver_inactive"),
    (lambda env, d: set_setting_now(env, "dispatch_enabled", False), "dispatch_disabled"),
    (lambda env, d: set_setting_now(env, "integrity_failed", True), "dispatch_disabled"),
    (lambda env, d: set_setting_now(env, "test_agent_gate", {"failed": True}),
     "dispatch_disabled"),
    (lambda env, d: env.execute(
        "INSERT INTO reflex.allowlist_entries (tenant_id, cidr, category, note, created_by)"
        " VALUES (%s, %s, 'other', 'test', 'test')", (TENANT_ZERO_ID, f"{SRC}/32")),
     "revalidation:allowlisted"),
    (lambda env, d: env.execute("UPDATE reflex.tenant_playbooks SET trigger_rule_ids ="
                                " '{101471}'"), "revalidation:rule_not_eligible"),
])
async def test_act_claim_refusals_name_the_reason(env, change, reason):
    d = await env.dispatched(SRC)
    change(env, d)
    response = await env.claim(d)
    assert (response.status_code, response.json()) == (409, {"error": "claim_refused"})
    (_s, _t, actor_type, actor_id, subject, payload), = env.events("nonce_claim_refused")
    assert (actor_type, actor_id, subject) == ("machine", "engine:k1", {"run_id": d.run_id})
    assert payload == {"nonce_id": d.nonce_id, "purpose": "act", "reason": reason}
    assert env.claims_rows(d.nonce_id)[0][:2] == ("refused", reason)
    assert env.run(d.run_id)["state"] == "dispatched"  # refusals never change state
    assert reason not in response.text


async def test_kill_switch_with_dispatch_enabled_forced_true(env):
    """ADV-KS-02: every flag is tested, so a direct settings edit cannot reopen dispatch."""
    for flag, value in (("integrity_failed", True), ("test_agent_gate", {"failed": True})):
        d = await env.dispatched(SRC if flag == "integrity_failed" else OTHER)
        set_setting_now(env, flag, value)
        set_setting_now(env, "dispatch_enabled", True)  # forced by direct SQL
        assert (await env.claim(d)).status_code == 409
        assert refusals(env, d.run_id)[-1]["reason"] == "dispatch_disabled"
        set_setting_now(env, flag, False if flag == "integrity_failed" else {"failed": False})


async def test_act_claim_while_ledger_appends_fail_is_409_unrecorded(env):
    """12.5.1 step 2 and 13.3 ``at051-append``: with ``ledger_head`` lowered by a superuser
    the refusal cannot be recorded, yet the act claim still fails closed with 409; the
    transaction rolls back (no claim row, no ledger row) and the worker is signalled."""
    d = await env.dispatched(SRC)
    set_setting_now(env, "dispatch_enabled", False)
    head_before = env.query("SELECT seq FROM reflex.ledger_head")[0][0]
    with env.super() as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute("UPDATE reflex.ledger_head SET seq = seq - 1")
    response = await env.claim(d)
    assert (response.status_code, response.json()) == (409, {"error": "claim_refused"})
    assert env.claims_rows(d.nonce_id) == []
    assert refusals(env, d.run_id) == []
    assert env.query("SELECT max(seq) FROM reflex.ledger")[0][0] == head_before
    assert env.run(d.run_id)["state"] == "dispatched"


@pytest.mark.parametrize(("age_s", "status"), [(300, 200), (301, 409)])
async def test_claim_freshness_300_s_after_the_decision(env, age_s, status):
    d = await env.dispatched(SRC)
    now = env.worker.db_now().replace(microsecond=0)
    decided = now - dt.timedelta(seconds=age_s)
    _approval(env, d.run_id, "created_at = %s, decided_at = %s, deadline = %s",
              (decided - dt.timedelta(seconds=30), decided, decided + dt.timedelta(seconds=870)))
    await env.machine.freeze(now)
    response = await env.claim(d)
    assert response.status_code == status
    if status == 409:
        assert [r["reason"] for r in refusals(env, d.run_id)] == ["stale_approval"]


@pytest.mark.parametrize("case", ["run_mismatch", "purpose_mismatch",
                                  "rollback_token_mismatch"])
async def test_run_purpose_and_token_mismatches(env, case):
    a = await env.dispatched(SRC)
    b = await env.dispatched(OTHER)
    overrides = {
        "run_mismatch": {"run_id": b.run_id},
        "purpose_mismatch": {"purpose": "rollback"},
        # ADV-BIND-06: computed for another run with the same address and agent.
        "rollback_token_mismatch": {"rollback_token": rollback_token.for_run(
            env.keys.ring, "k1", b.run_id, SRC, TEST_AGENT_ID)},
    }[case]
    assert (await env.claim(a, **overrides)).status_code == 409
    assert [r["reason"] for r in refusals(env, a.run_id)] == [case]
    assert env.claims_rows(a.nonce_id)[0][:2] == ("refused", case)


async def test_unknown_nonce_is_attributed_to_the_named_run_or_tenant_zero(env):
    """ADV-BIND-03, A-14."""
    d = await env.dispatched(SRC)
    stranger = secrets.token_urlsafe(24)
    response = await env.claim(d, jti="claim:" + stranger, dispatch_jti=stranger)
    assert response.status_code == 409
    missing_run = "00000000-0000-4000-8000-000000000123"
    assert (await env.claim(d, jti="claim:" + stranger + "x", dispatch_jti=stranger + "x",
                            run_id=missing_run)).status_code == 409
    rows = env.query("SELECT tenant_id::text, subject, payload FROM reflex.ledger"
                     " WHERE event_type = 'nonce_claim_refused' ORDER BY seq")
    assert rows == [
        (TENANT_ZERO_ID, {"run_id": d.run_id},
         {"nonce_id": "", "purpose": "act", "reason": "unknown_nonce"}),
        (TENANT_ZERO_ID, {}, {"nonce_id": "", "purpose": "act", "reason": "unknown_nonce"}),
    ]
    assert env.claims_rows(d.nonce_id) == []


# --------------------------------------------------------------------------
# Authentication (5.5.5) and content (A-13)
# --------------------------------------------------------------------------
async def test_no_header_is_401_and_never_ledgered(env):
    response = await env.post(CLAIM_PATH, None)
    assert (response.status_code, response.json()) == (401, {"error": "unauthorized"})
    assert response.headers["www-authenticate"] == "Bearer"
    assert env.events() == [] or all(e[1] != "nonce_claim_refused" for e in env.events())


def _hostile_tokens(env, d) -> dict[str, str]:
    base = claim_claims(d.claims)
    public_pem = (
        "-----BEGIN PUBLIC KEY-----\n"
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEexampleexampleexampleexampleexample\n"
        "-----END PUBLIC KEY-----\n")
    return {
        "alg_none": sign(base, b"", header={"alg": "none", "typ": "JWT"}).rsplit(".", 1)[0] + ".",
        "hs512": sign(base, env.engine_key, algorithm="HS512"),
        "hs384": sign(base, env.engine_key, algorithm="HS384"),
        "rs256_confusion": sign(base, public_pem.encode(), header={"alg": "RS256", "typ": "JWT"}),
        "dispatch_key": sign(base, env.keys.dispatch_key),
        "intake_key": sign(base, env.machine.keys["k1"]),
        "rollback_key": sign(base, env.keys.rollback_entries["k1"]),
        "wrong_aud": sign({**base, "aud": "reflex-engine-callback"}, env.engine_key),
        "wrong_iss": sign({**base, "iss": "reflex"}, env.engine_key),
        "lifetime_301": sign({**base, **times(lifetime=301)}, env.engine_key),
        "callback_token": sign(callback_claims(d.claims), env.engine_key),
    }


async def test_hostile_tokens_are_403_and_never_ledgered(env):
    d = await env.dispatched(SRC)
    for name, token in _hostile_tokens(env, d).items():
        response = await env.post(CLAIM_PATH, token)
        assert (response.status_code, response.json()) == (403, {"error": "forbidden"}), name
    assert env.events("nonce_claim_refused") == [] and env.claims_rows(d.nonce_id) == []
    assert (await env.claim(d)).status_code == 200  # the nonce is still unclaimed


async def test_lifetime_300_is_accepted(env):
    d = await env.dispatched(SRC)
    assert (await env.claim(d, **times(lifetime=300))).status_code == 200


@pytest.mark.parametrize("overrides", [
    {"run_id": "not-a-uuid"},
    {"run_id": "3F2B8C1E-5D4A-4E7B-9C0A-1B2C3D4E5F61"},
    {"purpose": "x"},
    {"rollback_token": "A" * 64},
    {"rollback_token": "a" * 63},
    {"rollback_token": DROP},
    {"run_id": DROP},
])
async def test_malformed_custom_claims_are_403(env, overrides):
    """ADV-JWT-21, ADV-BIND-09: the claim endpoint has no 422 (A-13)."""
    d = await env.dispatched(SRC)
    response = await env.claim(d, **overrides)
    assert (response.status_code, response.json()) == (403, {"error": "forbidden"})
    assert env.events("nonce_claim_refused") == [] and env.claims_rows(d.nonce_id) == []
    assert env.machine.ctx.sampler.failures() == {("claim", "bad_claim"): 1}


async def test_bad_dispatch_jti_fails_the_profile(env):
    d = await env.dispatched(SRC)
    response = await env.claim(d, jti="claim:short", dispatch_jti="short")
    assert response.status_code == 403
    assert env.machine.ctx.sampler.failures() == {("claim", "bad_claim"): 1}


async def test_body_cap_and_ignored_body(env):
    """ADV-JWT-24: over 16 KiB is 413; any other body behaves exactly as ``{}``."""
    d = await env.dispatched(SRC)
    token = sign(claim_claims(d.claims), env.engine_key)
    big = await env.post(CLAIM_PATH, token, body=b"x" * 16_385)
    assert (big.status_code, big.json()) == (413, {"error": "payload_too_large"})
    assert env.claims_rows(d.nonce_id) == []
    odd = await env.post(CLAIM_PATH, token,
                         body=b'not json {"run_id":"00000000-0000-4000-8000-000000000000"}')
    assert odd.status_code == 200
    assert env.claims_rows(d.nonce_id)[0][0] == "accepted"


async def test_forged_tokens_are_sampled_counted_and_never_ledgered(env, caplog):
    """ADV-JWT-23: 1,000 forged tokens in one minute from one peer."""
    d = await env.dispatched(SRC)
    forged = sign(claim_claims(d.claims), "f" * 43)
    caplog.set_level(logging.WARNING, logger="reflex.auth")
    before = len(env.events())
    for _ in range(1000):
        assert (await env.post(CLAIM_PATH, forged)).status_code == 403
    lines = [r for r in caplog.records if getattr(r, "event", "") == "auth_failure"]
    assert len(lines) <= 10
    assert all(getattr(r, "reason", "") == "bad_signature" for r in lines)
    assert env.machine.ctx.sampler.failures() == {("claim", "bad_signature"): 1000}
    assert len(env.events()) == before


# --------------------------------------------------------------------------
# Rollback claims (5.6 rb 5) [REQ-DSP-005, REQ-RB-005]
# --------------------------------------------------------------------------
async def test_rollback_claim_is_accepted_under_the_kill_switch(env):
    d = await env.dispatched(SRC)
    rb = await env.rollback_dispatched(d)
    set_setting_now(env, "dispatch_enabled", False)
    set_setting_now(env, "integrity_failed", True)
    assert (await env.claim(rb)).status_code == 200
    payloads = env.payloads("nonce_claimed", d.run_id)
    assert [p["purpose"] for p in payloads] == ["act", "rollback"]


async def test_rollback_claim_for_a_superseded_attempt_is_bad_state(env):
    """ADV-BIND-14: the nonce's attempt is not the run's current attempt."""
    d = await env.dispatched(SRC)
    rb = await env.rollback_dispatched(d, attempt=1, run_attempts=2)
    assert (await env.claim(rb)).status_code == 409
    assert refusals(env, d.run_id)[-1] == {"nonce_id": rb.nonce_id, "purpose": "rollback",
                                           "reason": "bad_state"}


async def test_rollback_claim_from_an_earlier_cycle_is_bad_state(env):
    d = await env.dispatched(SRC)
    rb = await env.rollback_dispatched(d, attempt=1, nonce_cycle=1, run_cycle=2)
    assert (await env.claim(rb)).status_code == 409
    assert refusals(env, d.run_id)[-1]["reason"] == "bad_state"


async def test_act_claim_on_an_active_run_is_bad_state(env):
    d = await env.dispatched(SRC)
    token = sign(claim_claims(d.claims), env.engine_key)
    env.execute("UPDATE reflex.runs SET state = 'failed' WHERE id = %s", (d.run_id,))
    assert (await env.post(CLAIM_PATH, token)).status_code == 409
    assert refusals(env, d.run_id)[-1]["reason"] == "bad_state"


# --------------------------------------------------------------------------
# Races, 200 iterations per order (ADV-BIND-18) [REQ-DSP-004, REQ-DSP-008]
# --------------------------------------------------------------------------
def _race_addresses(count: int) -> list[str]:
    net = ipaddress.ip_network("45.78.0.0/20")
    addresses = [str(a) for a in list(net.hosts())[:count]]
    assert_unseeded(*addresses)
    return addresses


async def _ordered(first, second, claim_first: bool):
    if claim_first:
        return await asyncio.gather(first, second)
    b, a = await asyncio.gather(second, first)
    return a, b


@pytest.fixture
async def race_env(make_worker, make_machine):
    return await build(make_worker, make_machine, worker_pool=6, machine_pool=6)


async def test_race_claim_against_retry_exhaustion(race_env):
    env = race_env
    addresses = iter(_race_addresses(2 * RACE_ITERATIONS))
    outcomes = {"claimed": 0, "failed": 0}
    for claim_first in (True, False):
        for _ in range(RACE_ITERATIONS):
            d, prepared = await env.prepared(next(addresses))

            async def exhaust(prepared=prepared):
                async with env.worker.pool.connection() as conn, conn.transaction():
                    return await dispatch.finish_undelivered(
                        conn, prepared, dispatch.REASON_EXHAUSTED, 3, chat_id=1)

            response, (failed, claimed) = await _ordered(env.claim(d), exhaust(), claim_first)
            state = env.run(d.run_id)["state"]
            rows = env.claims_rows(d.nonce_id)
            if response.status_code == 200:
                assert (state, failed, rows[0][0]) == ("dispatched", False, "accepted")
                outcomes["claimed"] += 1
            else:
                assert response.status_code == 409 and state == "dispatch_failed" and failed
                assert rows == [] or rows[0][:2] == ("refused", "bad_state")
                outcomes["failed"] += 1
    assert sum(outcomes.values()) == 2 * RACE_ITERATIONS
    _never_claimed_and_failed(env)


async def test_race_claim_against_the_dsp008_sweep(race_env):
    env = race_env
    addresses = iter(_race_addresses(2 * RACE_ITERATIONS))
    for claim_first in (True, False):
        for _ in range(RACE_ITERATIONS):
            d, _prepared = await env.prepared(next(addresses))
            (expires_at,), = env.query("SELECT expires_at FROM reflex.nonces WHERE id = %s",
                                       (d.nonce_id,))

            async def sweep(run_id=d.run_id, expires_at=expires_at):
                async with env.worker.pool.connection() as conn, conn.transaction():
                    # The sweep's own clock is past expires_at + 30 s; the claim's is not.
                    await conn.execute("SELECT set_config('reflex.test_now', %s, true)",
                                       ((expires_at + dt.timedelta(seconds=31)).isoformat(),))
                    return await dispatch.fail_unclaimed_one(conn, run_id, chat_id=1,
                                                             test_mode=True)

            response, failed = await _ordered(env.claim(d), sweep(), claim_first)
            state = env.run(d.run_id)["state"]
            if response.status_code == 200:
                assert state == "dispatched" and not failed
            else:
                assert response.status_code == 409 and state == "dispatch_failed" and failed
    _never_claimed_and_failed(env)


async def test_race_two_concurrent_claims_of_one_nonce(race_env):
    env = race_env
    addresses = iter(_race_addresses(RACE_ITERATIONS))
    for _ in range(RACE_ITERATIONS):
        d, _prepared = await env.prepared(next(addresses))
        token = sign(claim_claims(d.claims), env.engine_key)
        first, second = await asyncio.gather(env.post(CLAIM_PATH, token),
                                             env.post(CLAIM_PATH, token))
        assert sorted([first.status_code, second.status_code]) == [200, 409]
        assert [r[0] for r in env.claims_rows(d.nonce_id)] == ["accepted"]
    reasons = {r["reason"] for r in refusals(env)}
    assert reasons == {"duplicate"}


async def test_race_claim_against_callback(race_env):
    env = race_env
    addresses = iter(_race_addresses(RACE_ITERATIONS))
    for _ in range(RACE_ITERATIONS):
        d, _prepared = await env.prepared(next(addresses))
        claim_token = sign(claim_claims(d.claims), env.engine_key)
        callback_token = sign(callback_claims(d.claims), env.engine_key)
        claim_r, callback_r = await asyncio.gather(env.post(CLAIM_PATH, claim_token),
                                                   env.post(CALLBACK_PATH, callback_token))
        assert claim_r.status_code == 200
        state = env.run(d.run_id)["state"]
        if callback_r.status_code == 200:
            assert state == "active"
        else:
            assert callback_r.status_code == 409 and state == "dispatched"
            assert env.payloads("callback_refused", d.run_id)[-1]["reason"] == "unclaimed"


def _never_claimed_and_failed(env) -> None:
    rows = env.query(
        "SELECT count(*) FROM reflex.runs r JOIN reflex.nonces n ON n.run_id = r.id"
        " JOIN reflex.nonce_claims c ON c.nonce_id = n.id AND c.outcome = 'accepted'"
        " WHERE r.state = 'dispatch_failed'")
    assert rows == [(0,)]
