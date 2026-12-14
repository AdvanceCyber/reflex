"""AT-085 (WP-14 part): the stateless rollback token (spec 5.5.4, 5.3.1, 5.3.2, 5.3.4)
[REQ-RB-004, REQ-CISO-026, REQ-SEC-004].

Covered here at WP-14: the unit vector (computed independently with
``openssl dgst -sha256 -hmac``, ``tests/fixtures/rollback_token_vector.json``), the
binding to run, address and agent, constant-time comparison that refuses a
token computed with the dispatch key, ``rollback_key_id`` = the active kid
stored at act dispatch, and a ring rotation that keeps an earlier run's token
computable with its recorded kid while new dispatches record the new kid.

Under marker ``wp15``: a token computed with the dispatch key is refused at
claim (409 ``rollback_token_mismatch``) and at callback (422, no receipt, no
state change). Under ``wp16`` (spec 13.5): rotation during a block then rollback
with the run's recorded kid, and the retired key refused once the run is terminal
and ``keys retire-check`` allowed its removal.
"""

from __future__ import annotations

import base64
import json

import pytest

import engine_support
import rollback_support
from conftest import ROOT, TEST_AGENT_ID
from dispatch_support import FakeTime, Keys, approved_run, enable_dispatch
from mocks.n8n_engine import EngineMock
from p1_support import GLOBAL_V4, assert_unseeded
from reflex.crypto import keyring, rollback_token
from reflex.worker.dispatcher import Dispatcher

VECTOR = json.loads((ROOT / "tests" / "fixtures" / "rollback_token_vector.json")
                    .read_text(encoding="utf-8"))


@pytest.mark.at("AT-085")
def test_unit_vector_matches_independent_openssl_value():
    ring = keyring.parse(f"v1;active={VECTOR['key_id']};{VECTOR['key_id']}={VECTOR['key']}")
    assert rollback_token.message(VECTOR["run_id"], VECTOR["srcip"], VECTOR["agent_id"]) \
        == VECTOR["message"].encode("ascii")
    token = rollback_token.for_run(ring, VECTOR["key_id"], VECTOR["run_id"], VECTOR["srcip"],
                                   VECTOR["agent_id"])
    assert token == VECTOR["expected_hmac_hex"]
    assert rollback_token.matches(token, ring, "k1", VECTOR["run_id"], VECTOR["srcip"],
                                  VECTOR["agent_id"])


@pytest.mark.at("AT-085")
def test_token_binds_run_address_agent_and_key():
    keys = Keys()
    ring = keys.ring
    run_id, other_run = VECTOR["run_id"], "3f2b8c1e-5d4a-4e7b-9c0a-1b2c3d4e5f61"
    good = rollback_token.for_run(ring, "k1", run_id, "45.77.10.23", "013")
    assert rollback_token.TOKEN_RE.fullmatch(good)
    for presented in (
        rollback_token.for_run(ring, "k1", other_run, "45.77.10.23", "013"),  # another run
        rollback_token.for_run(ring, "k1", run_id, "45.77.10.24", "013"),      # another IP
        rollback_token.for_run(ring, "k1", run_id, "45.77.10.23", "014"),      # another agent
        rollback_token.compute(keys.dispatch_key, run_id, "45.77.10.23", "013"),  # dispatch key
        good.upper(), good[:-1], "", None, 12345,
    ):
        assert not rollback_token.matches(presented, ring, "k1", run_id, "45.77.10.23", "013")
    assert rollback_token.matches(good, ring, "k1", run_id, "45.77.10.23", "013")
    # An unknown or missing kid never compares equal (5.3.2).
    assert not rollback_token.matches(good, ring, "k9", run_id, "45.77.10.23", "013")
    assert not rollback_token.matches(good, ring, None, run_id, "45.77.10.23", "013")
    with pytest.raises(rollback_token.RollbackTokenError):
        rollback_token.for_run(ring, "k9", run_id, "45.77.10.23", "013")


@pytest.mark.parametrize(("run_id", "srcip", "agent_id"), [
    ("not-a-uuid", "45.77.10.23", "013"),
    (VECTOR["run_id"], "45.77.10.23|013", "013"),
    (VECTOR["run_id"], "::ffff:45.77.10.23", "013"),
    (VECTOR["run_id"], "45.77.10.23", "013|x"),
    (VECTOR["run_id"], "45.77.10.23", "13"),
])
def test_inputs_cannot_smuggle_a_separator(run_id, srcip, agent_id):
    with pytest.raises(rollback_token.RollbackTokenError):
        rollback_token.message(run_id, srcip, agent_id)


@pytest.mark.anyio
@pytest.mark.at("AT-085")
async def test_rollback_key_id_recorded_and_rotation_keeps_old_runs_computable(worker):
    enable_dispatch(worker)
    keys, fake = Keys(), FakeTime()

    async def dispatch_one(srcip: str) -> tuple[str, dict]:
        with worker.db.connect("super") as conn:
            ids = approved_run(conn, srcip)
        dispatcher = Dispatcher(keys.dispatch_key, keys.ring,
                                password=worker.db.cluster.app_password,
                                sleep=fake.sleep, clock=fake.clock)
        try:
            with EngineMock(script=(202,)) as engine:
                await dispatcher.scan(worker.ctx)
                await dispatcher.drain()
        finally:
            await dispatcher.close()
        (request,) = engine.requests
        payload = request.bearer.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(
            payload + "=" * (-len(payload) % 4)))
        return ids["run_id"], claims

    first, first_claims = await dispatch_one("45.77.10.31")
    keys.rotate("k2")  # k2 active, k1 still listed (verify-only)
    second, second_claims = await dispatch_one("45.77.10.32")
    kids = dict(worker.query("SELECT id::text, rollback_key_id FROM reflex.runs"
                             " WHERE id IN (%s, %s)", (first, second)))
    assert kids == {first: "k1", second: "k2"}
    ring = keys.ring
    assert rollback_token.matches(first_claims["rollback_token"], ring, "k1", first,
                                  "45.77.10.31", TEST_AGENT_ID)
    assert rollback_token.matches(second_claims["rollback_token"], ring, "k2", second,
                                  "45.77.10.32", TEST_AGENT_ID)
    # The token of a run is checked only with its recorded kid.
    assert not rollback_token.matches(first_claims["rollback_token"], ring, "k2", first,
                                      "45.77.10.31", TEST_AGENT_ID)
    assert len(first_claims["rollback_token"]) == 64


# --------------------------------------------------------------------------
# Under marker wp15 (spec 5.6 act 4, 5.7 step 6): the dispatch-key token
# --------------------------------------------------------------------------
ENGINE_SRC = GLOBAL_V4[80:82]


@pytest.fixture
async def engine(make_worker, make_machine):
    assert_unseeded(*ENGINE_SRC)
    return await engine_support.build(make_worker, make_machine)


def _dispatch_key_token(env, d) -> str:
    """The token a holder of only the dispatch key could compute."""
    token = rollback_token.compute(env.keys.dispatch_key, d.run_id, d.claims["srcip"],
                                   d.claims["agent_id"])
    assert token != d.claims["rollback_token"] and rollback_token.TOKEN_RE.fullmatch(token)
    return token


@pytest.mark.anyio
@pytest.mark.wp15
@pytest.mark.at("AT-085")
async def test_dispatch_key_token_is_refused_at_claim_409(engine):
    d = await engine.dispatched(ENGINE_SRC[0])
    response = await engine.claim(d, rollback_token=_dispatch_key_token(engine, d))
    assert (response.status_code, response.json()) == (409, {"error": "claim_refused"})
    (payload,) = engine.payloads("nonce_claim_refused", d.run_id)
    assert payload == {"nonce_id": d.nonce_id, "purpose": "act",
                       "reason": "rollback_token_mismatch"}
    assert engine.claims_rows(d.nonce_id)[0][:2] == ("refused", "rollback_token_mismatch")
    assert engine.run(d.run_id)["state"] == "dispatched"


@pytest.mark.anyio
@pytest.mark.wp15
@pytest.mark.at("AT-085")
async def test_dispatch_key_token_is_refused_at_callback_422(engine):
    d = await engine.dispatched(ENGINE_SRC[1])
    assert (await engine.claim(d)).status_code == 200
    response = await engine.callback(d, rollback_token=_dispatch_key_token(engine, d))
    assert (response.status_code, response.json()) == (422, {"error": "invalid_rollback_token"})
    assert engine.receipts(d.run_id) == []
    assert engine.run(d.run_id)["state"] == "dispatched"
    assert engine.payloads("callback_received", d.run_id) == []
    # The genuine token still records the outcome afterwards.
    assert (await engine.callback(d)).status_code == 200
    assert engine.run(d.run_id)["state"] == "active"


# --------------------------------------------------------------------------
# Under marker wp16 (spec 5.3.4, 4.2 T14): rotation during a block, then retirement
# --------------------------------------------------------------------------
ROTATION_SRC = GLOBAL_V4[82:84]


@pytest.fixture
async def rotation_env(make_worker, make_machine):
    assert_unseeded(*ROTATION_SRC)
    return await engine_support.build(make_worker, make_machine)


def _restart_machine_with(env) -> None:
    """A re-render of ``machine/rollback_token_keyring`` read at start-up (11.5)."""
    env.machine.ctx.rollback_ring = env.keys.ring


@pytest.mark.anyio
@pytest.mark.wp16
@pytest.mark.at("AT-085")
async def test_rotation_during_a_block_then_rollback_and_retired_key_refused(rotation_env, cli):
    env = rotation_env
    old = await rollback_support.active(env, ROTATION_SRC[0])  # records k1
    env.keys.rotate("k2")  # k2 active, k1 verify-only; worker and machine re-rendered
    _restart_machine_with(env)
    new = await rollback_support.active(env, ROTATION_SRC[1])  # records k2
    assert dict(env.query("SELECT id::text, rollback_key_id FROM reflex.runs")) == {
        old.run_id: "k1", new.run_id: "k2"}
    refused = cli("keys", "retire-check", "--ring", "rollback", "--kid", "k1")
    assert (refused.code, refused.json()["non_terminal_runs"]) == (1, 1)

    # The rollback of the k1 run, signed by a worker whose active kid is now k2.
    await env.freeze(env.worker.db_now())
    assert (await rollback_support.request(env, old.run_id)).accepted
    rb = await rollback_support.one_rollback(env)
    assert rb.claims["rollback_token"] == old.claims["rollback_token"]
    assert rb.claims["rollback_token"] == rollback_token.for_run(
        env.keys.ring, "k1", old.run_id, ROTATION_SRC[0], TEST_AGENT_ID)
    assert (await env.claim(rb.dispatched)).status_code == 200
    assert (await env.callback(rb.dispatched)).json() == {"status": "recorded",
                                                          "applied": True}
    assert env.run(old.run_id)["state"] == "rolled_back"

    # The k1 run is terminal: k1 may retire, and is removed from the ring.
    allowed = cli("keys", "retire-check", "--ring", "rollback", "--kid", "k1")
    assert (allowed.code, allowed.json()["retire_ok"]) == (0, True)
    retired_key = env.keys.rollback_entries.pop("k1").encode("ascii")
    _restart_machine_with(env)
    ring = env.keys.ring
    assert ring.get("k1") is None
    assert not rollback_token.matches(old.claims["rollback_token"], ring, "k1", old.run_id,
                                      ROTATION_SRC[0], TEST_AGENT_ID)
    # A token computed with the retired key is refused for a live run (409 at claim).
    await env.freeze(env.worker.db_now())
    assert (await rollback_support.request(env, new.run_id)).accepted
    rb_new = await rollback_support.one_rollback(env)
    forged = rollback_token.compute(retired_key, new.run_id, ROTATION_SRC[1], TEST_AGENT_ID)
    response = await env.claim(rb_new.dispatched, rollback_token=forged)
    assert (response.status_code, response.json()) == (409, {"error": "claim_refused"})
    assert env.payloads("nonce_claim_refused", new.run_id)[-1] == {
        "nonce_id": rb_new.nonce_id, "purpose": "rollback",
        "reason": "rollback_token_mismatch"}
