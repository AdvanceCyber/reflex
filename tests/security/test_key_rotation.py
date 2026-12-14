"""AT-056: engine key rotation (spec 5.3.2, 5.3.4; QA ADV-JWT-10) [REQ-SEC-015].

Rotation is add ``k2`` (both listed), switch ``active``, then remove ``k1``;
each step is a new ``REFLEX_ENGINE_KEYS`` value read at start-up. The tests
model the restart by replacing the machine context's parsed ring, which is
exactly what :func:`reflex.web.machine_app.build_from_env` produces from the
new value. Each accepted token counts ``auth_kid_used{engine,<kid>}``, which
is the evidence ``reflex keys retire-check`` uses before a key is removed.
"""

from __future__ import annotations

import pytest

from conftest import new_key
from engine_support import (
    CALLBACK_PATH,
    CLAIM_PATH,
    build,
    callback_claims,
    claim_claims,
    engine_ring,
    sign,
)
from p1_support import GLOBAL_V4, assert_unseeded
from reflex.crypto import keyring

pytestmark = [pytest.mark.at("AT-056"), pytest.mark.anyio]

HEADER = {"alg": "HS256", "typ": "JWT"}


@pytest.fixture
async def rotation(make_worker, make_machine):
    text, entries = engine_ring("k1", "k2", active="k1")
    env = await build(make_worker, make_machine, engine_ring_text=text)
    return env, entries


def restart_with(env, ring_text: str) -> None:
    env.machine.ctx.engine_ring = keyring.parse(ring_text)


async def dispatched(env, index: int):
    src = GLOBAL_V4[index]
    assert_unseeded(src)
    return await env.dispatched(src)


async def test_k1_and_k2_both_accepted_while_listed(rotation):
    env, entries = rotation
    first, second = await dispatched(env, 70), await dispatched(env, 71)
    r1 = await env.post(CLAIM_PATH, sign(claim_claims(first.claims), entries["k1"],
                                         header={**HEADER, "kid": "k1"}))
    r2 = await env.post(CLAIM_PATH, sign(claim_claims(second.claims), entries["k2"],
                                         header={**HEADER, "kid": "k2"}))
    assert (r1.status_code, r2.status_code) == (200, 200)
    # After the switch the old key stays valid until it is removed.
    restart_with(env, f"v1;active=k2;k1={entries['k1']};k2={entries['k2']}")
    r3 = await env.post(CALLBACK_PATH, sign(callback_claims(first.claims), entries["k1"],
                                            header={**HEADER, "kid": "k1"}))
    r4 = await env.post(CALLBACK_PATH, sign(callback_claims(second.claims), entries["k2"]))
    assert (r3.status_code, r4.status_code) == (200, 200)
    assert env.machine.ctx.sampler.kids_used() == {("engine", "k1"): 2, ("engine", "k2"): 2}


async def test_k1_after_retirement_is_403(rotation):
    env, entries = rotation
    restart_with(env, f"v1;active=k2;k2={entries['k2']}")
    d = await dispatched(env, 72)
    for header in ({**HEADER, "kid": "k1"}, HEADER):
        response = await env.post(CLAIM_PATH, sign(claim_claims(d.claims), entries["k1"],
                                                   header=header))
        assert (response.status_code, response.json()) == (403, {"error": "forbidden"})
    assert env.machine.ctx.sampler.failures() == {("claim", "bad_header"): 1,
                                                  ("claim", "bad_signature"): 1}
    assert env.query("SELECT count(*) FROM reflex.nonce_claims") == [(0,)]
    accepted = await env.post(CLAIM_PATH, sign(claim_claims(d.claims), entries["k2"],
                                               header={**HEADER, "kid": "k2"}))
    assert accepted.status_code == 200
    assert env.machine.ctx.sampler.kids_used() == {("engine", "k2"): 1}


async def test_no_kid_tries_every_entry(rotation):
    """ADV-JWT-10: n8n may omit ``kid`` (P-05.1), so every listed entry is tried."""
    env, entries = rotation
    d = await dispatched(env, 73)
    response = await env.post(CLAIM_PATH, sign(claim_claims(d.claims), entries["k2"]))
    assert response.status_code == 200
    assert env.machine.ctx.sampler.kids_used() == {("engine", "k2"): 1}


async def test_no_kid_with_a_key_that_was_never_listed_is_403(rotation):
    env, _ = rotation
    d = await dispatched(env, 74)
    response = await env.post(CLAIM_PATH, sign(claim_claims(d.claims), new_key()))
    assert response.status_code == 403
    assert env.machine.ctx.sampler.failures() == {("claim", "bad_signature"): 1}
    assert env.machine.ctx.sampler.kids_used() == {}
