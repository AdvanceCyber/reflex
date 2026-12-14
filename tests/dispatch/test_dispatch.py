"""AT-033 (WP-14 part): the act dispatch path (spec 4.2 T5, T6, T10; 4.3; 4.4; 5.5.1;
5.5.2) [REQ-DSP-001, REQ-DSP-002, REQ-DSP-003, REQ-DSP-004, REQ-DSP-005, REQ-DSP-006,
REQ-DSP-008, REQ-CISO-005, REQ-SEC-016, REQ-PERF-002].

Covered here at WP-14: the token (header bytes, the exact 5.5.1 claims with
values from the run, an independent HMAC check), the body ``{}``, the
provisional ``block_expires_at``, the nonce and ``claims_json`` committed before
the HTTP request and unique, retries only on connect errors, timeouts, 5xx and
unexpected 2xx with the same token, no retry on 4xx or a redirect (never
followed), 401/403/409/422 ledgered as ``dispatch_refused_by_engine``, T10 at
the end of an undelivered delivery, the kill switch and the stale-approval
T6, validation before signing, the DSP-008 sweep, and the NOTIFY wake-up.

Under marker ``wp15`` (spec 13.5): "claimed ``jti`` keeps ``dispatched``" and the
two A-52 end states of QA ADV-N8N-21. The engine mock makes the real WP-15
claim (``POST /api/engine/claim`` on the machine app, same database and
rollback ring) while the dispatch request is open, as the act workflow does.
"""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import hmac
import json
import math
from dataclasses import dataclass

import httpx
import jwt
import psycopg
import pytest
import rfc8785

from conftest import TEST_AGENT_ID
from dispatch_support import (
    TELEGRAM_USER_ID,
    FakeTime,
    Keys,
    approved_run,
    enable_dispatch,
)
from engine_support import CLAIM_PATH, claim_claims, sign
from mocks.n8n_engine import ACT_PATH, BASE_URL, EngineMock
from p1_support import MACHINE_ENV, enable_p1
from reflex.constants import TENANT_ZERO_ID, TENANT_ZERO_SLUG
from reflex.crypto import rollback_token
from reflex.ledger.canonical import format_timestamp
from reflex.services import dispatch
from reflex.services.sweep import production_items, run_startup_sweep
from reflex.worker.dispatcher import Dispatcher
from reflex.worker.scheduler import Scheduler, production_steps

pytestmark = [pytest.mark.anyio]

SRC = "45.77.10.21"


class Env:
    def __init__(self, worker, keys: Keys, fake: FakeTime) -> None:
        self.worker = worker
        self.keys = keys
        self.fake = fake
        self.dispatcher = self.make()

    def make(self, **kw) -> Dispatcher:
        kw.setdefault("sleep", self.fake.sleep)
        kw.setdefault("clock", self.fake.clock)
        return Dispatcher(self.keys.dispatch_key, self.keys.ring,
                          password=self.worker.db.cluster.app_password, **kw)

    def super(self):
        return self.worker.db.connect("super")

    def approved(self, srcip: str = SRC, **kw) -> dict:
        with self.super() as conn:
            return approved_run(conn, srcip, **kw)

    async def dispatch(self) -> list[str]:
        started = await self.dispatcher.scan(self.worker.ctx)
        await self.dispatcher.drain()
        return started

    def run(self, run_id: str) -> dict:
        row = self.worker.query(
            "SELECT state, state_reason, dispatched_at, block_expires_at, rollback_key_id"
            " FROM reflex.runs WHERE id = %s", (run_id,))[0]
        return dict(zip(("state", "state_reason", "dispatched_at", "block_expires_at",
                         "rollback_key_id"), row, strict=True))

    def nonces(self, run_id: str) -> list[tuple]:
        return self.worker.query(
            "SELECT id::text, jti, claims_json, issued_at, expires_at, purpose FROM reflex.nonces"
            " WHERE run_id = %s", (run_id,))

    def attempts(self, run_id: str) -> list[tuple]:
        return self.worker.query(
            "SELECT a.attempt, a.http_status, a.outcome, a.error_class"
            " FROM reflex.dispatch_attempts a JOIN reflex.nonces n ON n.id = a.nonce_id"
            " WHERE n.run_id = %s ORDER BY a.attempt", (run_id,))

    def events(self, run_id: str, event_type: str | None = None) -> list[tuple]:
        return [e for e in self.worker.events(event_type)
                if (e[4] or {}).get("run_id") == run_id]

    def card(self, run_id: str) -> str:
        return self.worker.query("SELECT desired_text FROM reflex.telegram_messages"
                                 " WHERE run_id = %s AND kind = 'card'", (run_id,))[0][0]


@pytest.fixture
async def env(worker):
    enable_dispatch(worker)
    built = Env(worker, Keys(), FakeTime())
    try:
        yield built
    finally:
        await built.dispatcher.close()


def b64decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


# --------------------------------------------------------------------------
# Token, body, nonce (REQ-DSP-001..003)
# --------------------------------------------------------------------------
@pytest.mark.at("AT-033")
async def test_token_claims_body_and_nonce_first(env):
    ids = env.approved()
    seen = {}

    def at_request(recorded):
        # The nonce row and the dispatched state are committed before the request.
        header, payload, _sig = recorded.bearer.split(".")
        jti = json.loads(b64decode(payload))["jti"]
        seen["rows"] = env.worker.query(
            "SELECT n.jti, r.state FROM reflex.nonces n JOIN reflex.runs r ON r.id = n.run_id"
            " WHERE n.jti = %s", (jti,))

    with EngineMock(script=(202,), on_request=at_request) as engine:
        assert await env.dispatch() == [ids["run_id"]]
    assert len(engine.requests) == 1
    request = engine.requests[0]
    assert request.url == BASE_URL + ACT_PATH
    assert request.body == b"{}"
    assert request.headers["content-type"] == "application/json"
    token = request.bearer
    assert len(seen["rows"]) == 1 and seen["rows"][0][1] == "dispatched"

    header_b64, payload_b64, sig_b64 = token.split(".")
    assert b64decode(header_b64) == b'{"alg":"HS256","typ":"JWT"}'
    key = env.keys.dispatch_key
    expected_sig = hmac.new(key, f"{header_b64}.{payload_b64}".encode(), hashlib.sha256).digest()
    assert b64decode(sig_b64) == expected_sig  # independent HMAC-SHA256 check
    claims = jwt.decode(token, key, algorithms=["HS256"], audience="reflex-p1-act",
                        issuer="reflex", options={"require": ["exp", "iat", "nbf", "jti"]})

    run = env.run(ids["run_id"])
    (nonce_id, jti, stored, issued_at, expires_at, purpose), = env.nonces(ids["run_id"])
    rb = rollback_token.compute(env.keys.ring.get("k1"), ids["run_id"], SRC, TEST_AGENT_ID)
    iat = math.floor(run["dispatched_at"].timestamp())
    assert claims == {
        "iss": "reflex",
        "aud": "reflex-p1-act",
        "jti": jti,
        "iat": iat,
        "nbf": iat - 30,
        "exp": iat + 120,
        "run_id": ids["run_id"],
        "purpose": "act",
        "incident_id": ids["incident_id"],
        "tenant": {"id": TENANT_ZERO_ID, "slug": TENANT_ZERO_SLUG},
        "agent_id": TEST_AGENT_ID,
        "srcip": SRC,
        "block_until": math.floor(run["block_expires_at"].timestamp()),
        "approver": {"id": ids["approver_id"], "telegram_user_id": TELEGRAM_USER_ID,
                     "channel": "telegram", "decided_at": format_timestamp(ids["decided_at"])},
        "rollback_token": rb,
    }
    assert b64decode(payload_b64) == rfc8785.dumps(claims)  # JCS payload text
    assert len(jti) == 32 and purpose == "act"
    assert stored == rfc8785.dumps({k: v for k, v in claims.items()
                                    if k != "rollback_token"}).decode()
    assert "rollback_token" not in json.loads(stored)
    assert expires_at.timestamp() == iat + 120 and issued_at == run["dispatched_at"]
    assert run["state"] == "dispatched" and run["rollback_key_id"] == "k1"
    assert run["block_expires_at"] - run["dispatched_at"] == dt.timedelta(seconds=3600)
    assert dispatch.rebuild_token(stored, rb, key) == token  # 5.5.2, byte-identical

    (_s, _t, actor_type, actor_id, subject, payload), = env.events(ids["run_id"],
                                                                   "dispatch_attempted")
    assert (actor_type, actor_id) == ("system", "system:dispatcher")
    assert payload == {"nonce_id": nonce_id, "purpose": "act",
                       "block_expires_at": format_timestamp(run["block_expires_at"]),
                       "rollback_key_id": "k1"}
    assert env.attempts(ids["run_id"]) == [(1, 202, "accepted", None)]
    assert "Status: Dispatched at " in env.card(ids["run_id"])
    # No token, signature or rollback token anywhere in the ledger (REQ-LED-007).
    ledger_text = json.dumps([e[5] for e in env.worker.events()])
    assert token not in ledger_text and rb not in ledger_text and sig_b64 not in ledger_text
    assert env.worker.query("SELECT count(*) FROM reflex.telegram_messages"
                            " WHERE kind = 'notice'") == [(0,)]


@pytest.mark.at("AT-033")
async def test_jti_unique_and_never_reminted(env):
    ids = env.approved()
    with EngineMock(script=(202,)) as engine:
        await env.dispatch()
        assert await env.dispatch() == []  # dispatched: nothing more for this approval
    assert len(engine.requests) == 1
    (_nonce_id, jti, stored, issued_at, expires_at, _p), = env.nonces(ids["run_id"])
    other = env.approved("45.77.10.22")
    with env.super() as conn:
        with pytest.raises(psycopg.errors.UniqueViolation):  # jti UNIQUE (REQ-DSP-003)
            conn.execute(
                "INSERT INTO reflex.nonces (tenant_id, run_id, purpose, jti, claims_json,"
                " issued_at, expires_at) VALUES (%s, %s, 'act', %s, '{}', %s, %s)",
                (TENANT_ZERO_ID, other["run_id"], jti, issued_at, expires_at))
        with pytest.raises(psycopg.errors.UniqueViolation):  # one act nonce per run
            conn.execute(
                "INSERT INTO reflex.nonces (tenant_id, run_id, purpose, jti, claims_json,"
                " issued_at, expires_at) VALUES (%s, %s, 'act', %s, '{}', %s, %s)",
                (TENANT_ZERO_ID, ids["run_id"], dispatch.new_jti(), issued_at, expires_at))


# --------------------------------------------------------------------------
# Delivery and retry (REQ-DSP-004, REQ-DSP-006)
# --------------------------------------------------------------------------
@pytest.mark.at("AT-033")
async def test_5xx_retried_three_times_with_one_token_then_dispatch_failed(env):
    ids = env.approved()
    with EngineMock(script=(500, 502, 503)) as engine:
        await env.dispatch()
    assert len(engine.requests) == 3
    assert len({r.bearer for r in engine.requests}) == 1  # the same token every time
    assert env.fake.sleeps == [2, 5]
    assert env.attempts(ids["run_id"]) == [(1, 500, "retryable", None),
                                           (2, 502, "retryable", None),
                                           (3, 503, "retryable", None)]
    run = env.run(ids["run_id"])
    assert (run["state"], run["state_reason"]) == ("dispatch_failed", "retries_exhausted")
    (nonce_id, *_rest), = env.nonces(ids["run_id"])
    (*_h, payload), = env.events(ids["run_id"], "dispatch_failed")
    assert payload == {"nonce_id": nonce_id, "purpose": "act", "reason": "retries_exhausted",
                       "attempts": 3}
    assert env.events(ids["run_id"], "dispatch_refused_by_engine") == []
    short = ids["run_id"].replace("-", "")[:8]
    assert env.worker.notices() == [
        f"Reflex notice: dispatch of {SRC} on {TEST_AGENT_ID} failed (retries_exhausted)."
        f" No action was taken. Run {short}."]
    assert "Status: Dispatch failed (retries_exhausted)." in env.card(ids["run_id"])


@pytest.mark.at("AT-033")
@pytest.mark.parametrize("status", [401, 403, 409, 422])
async def test_engine_refusal_is_not_retried_and_is_ledgered(env, status):
    ids = env.approved()
    with EngineMock(script=(status,)) as engine:
        await env.dispatch()
    assert len(engine.requests) == 1 and env.fake.sleeps == []
    assert env.attempts(ids["run_id"]) == [(1, status, "refused", None)]
    (nonce_id, *_rest), = env.nonces(ids["run_id"])
    (*_h, refused), = env.events(ids["run_id"], "dispatch_refused_by_engine")
    assert refused == {"nonce_id": nonce_id, "purpose": "act", "http_status": status}
    run = env.run(ids["run_id"])
    assert (run["state"], run["state_reason"]) == ("dispatch_failed", "engine_refused")
    (*_h, failed), = env.events(ids["run_id"], "dispatch_failed")
    assert failed["reason"] == "engine_refused" and failed["attempts"] == 1
    assert len(env.worker.notices()) == 1


@pytest.mark.at("AT-033")
async def test_other_4xx_not_retried_and_not_a_refusal_event(env):
    ids = env.approved()
    with EngineMock(script=(400,)) as engine:
        await env.dispatch()
    assert len(engine.requests) == 1
    assert env.attempts(ids["run_id"]) == [(1, 400, "refused", None)]
    assert env.events(ids["run_id"], "dispatch_refused_by_engine") == []
    assert env.run(ids["run_id"])["state"] == "dispatch_failed"


@pytest.mark.at("AT-033")
async def test_connect_errors_and_timeouts_are_retried(env):
    ids = env.approved()
    script = (httpx.ConnectError("refused"), httpx.ReadTimeout("stall"), 202)
    with EngineMock(script=script) as engine:
        await env.dispatch()
    assert len(engine.requests) == 3 and len({r.bearer for r in engine.requests}) == 1
    assert env.attempts(ids["run_id"]) == [(1, None, "network_error", None),
                                           (2, None, "timeout", None),
                                           (3, 202, "accepted", None)]
    assert env.run(ids["run_id"])["state"] == "dispatched"
    assert env.events(ids["run_id"], "dispatch_failed") == []


@pytest.mark.at("AT-033")
async def test_unexpected_2xx_is_retried_never_delivered(env):
    ids = env.approved()
    script = (200, (202, b'{"status":"queued"}'), (202, b'{"status":"accepted"}'))
    with EngineMock(script=script) as engine:
        await env.dispatch()
    assert len(engine.requests) == 3
    assert env.attempts(ids["run_id"]) == [(1, 200, "unexpected_2xx", "empty_body"),
                                           (2, 202, "unexpected_2xx", "body_mismatch"),
                                           (3, 202, "accepted", None)]
    assert env.run(ids["run_id"])["state"] == "dispatched"


async def test_redirect_is_never_followed(env):
    """REQ-SEC-016: a 302 from the engine side is recorded and not followed."""
    ids = env.approved()
    with EngineMock(script=(302,)) as engine:
        await env.dispatch()
    assert len(engine.requests) == 1
    assert env.attempts(ids["run_id"]) == [(1, 302, "refused", None)]
    assert env.run(ids["run_id"])["state"] == "dispatch_failed"


async def test_no_attempt_starts_within_10_s_of_exp(env):
    ids = env.approved()

    async def slow_sleep(seconds):  # the retry wait lands past exp − 10 s
        env.fake.sleeps.append(seconds)
        env.fake.now += 115

    env.dispatcher = env.make(sleep=slow_sleep)
    with EngineMock(script=(500,)) as engine:
        await env.dispatch()
    assert len(engine.requests) == 1
    run = env.run(ids["run_id"])
    assert (run["state"], run["state_reason"]) == ("dispatch_failed", "retries_exhausted")
    (*_h, failed), = env.events(ids["run_id"], "dispatch_failed")
    assert failed["attempts"] == 1


# --------------------------------------------------------------------------
# Kill switch and freshness (REQ-DSP-005, REQ-CISO-005)
# --------------------------------------------------------------------------
@pytest.mark.parametrize(("key", "value"), [
    ("dispatch_enabled", False),
    ("integrity_failed", True),
    ("test_agent_gate", {"failed": True, "alert_id": None, "detected_at": None,
                         "baseline_received_at": None, "baseline_alert_id": None}),
])
async def test_kill_switch_blocks_an_approved_run(env, key, value):
    ids = env.approved()
    env.worker.set_setting(key, value)
    with EngineMock() as engine:
        await env.dispatch()
    assert engine.requests == [] and env.nonces(ids["run_id"]) == []
    run = env.run(ids["run_id"])
    assert (run["state"], run["state_reason"]) == ("dispatch_blocked", "dispatch_disabled")
    (*_h, payload), = env.events(ids["run_id"], "dispatch_blocked")
    assert payload == {"reason": "dispatch_disabled",
                       "decided_at": format_timestamp(ids["decided_at"])}
    assert env.worker.notices() == []
    assert "Status: Not dispatched (kill switch on). No action taken." in env.card(ids["run_id"])


async def test_kill_switch_is_reread_on_every_dispatch(env):
    env.worker.set_setting("dispatch_enabled", False)
    first = env.approved("45.77.10.23")
    with EngineMock() as engine:
        await env.dispatch()
        env.worker.set_setting("dispatch_enabled", True)
        second = env.approved("45.77.10.24")
        await env.dispatch()
    assert env.run(first["run_id"])["state"] == "dispatch_blocked"
    assert env.run(second["run_id"])["state"] == "dispatched"
    assert len(engine.requests) == 1


@pytest.mark.parametrize(("ago", "state"), [(55, "dispatched"), (61, "dispatch_blocked")])
async def test_dispatch_freshness_60_s(env, ago, state):
    ids = env.approved(decided_ago_s=ago)
    with EngineMock() as engine:
        await env.dispatch()
    run = env.run(ids["run_id"])
    assert run["state"] == state
    if state == "dispatch_blocked":
        assert engine.requests == [] and run["state_reason"] == "stale_approval"
        assert env.worker.notices() == [
            f"Reflex notice: approved block of {SRC} was not dispatched: the approval is older"
            " than 60 s."]
        assert "Not dispatched (stale approval)" in env.card(ids["run_id"])
    else:
        assert len(engine.requests) == 1


# --------------------------------------------------------------------------
# Validation before signing (REQ-SEC-016)
# --------------------------------------------------------------------------
@pytest.mark.parametrize(("agent_id", "srcip"), [
    ("008&x=1", SRC), ("000", SRC), ("013", "045.77.10.5"), ("013", "::ffff:45.77.10.5"),
])
async def test_invalid_snapshot_is_never_signed(env, caplog, agent_id, srcip):
    snapshot = {"srcip": srcip, "agent_id": agent_id, "agent_name": "reflex-test-01",
                "block_duration_s": 3600, "playbook_version_id": "00000000-0000-4000-8000-0"
                "00000000001"}
    ids = env.approved(action=snapshot)
    with EngineMock() as engine:
        await env.dispatch()
    assert engine.requests == [] and env.nonces(ids["run_id"]) == []
    assert env.run(ids["run_id"])["state"] == "approved"
    assert env.events(ids["run_id"], "dispatch_attempted") == []
    assert "dispatch_invalid_action" in caplog.text


def test_build_claims_validates_agent_and_srcip_before_signing():
    base = dict(purpose="act", jti=dispatch.new_jti(), iat=1_800_000_000,
                run_id="3f2b8c1e-5d4a-4e7b-9c0a-1b2c3d4e5f60",
                incident_id="3f2b8c1e-5d4a-4e7b-9c0a-1b2c3d4e5f61", tenant_id=TENANT_ZERO_ID,
                tenant_slug="tenant0", agent_id="013", srcip=SRC, block_until=1_800_003_600,
                approver={"id": "3f2b8c1e-5d4a-4e7b-9c0a-1b2c3d4e5f62", "telegram_user_id": None,
                          "channel": "reflex", "decided_at": "2026-12-13T10:00:00.000000Z"},
                rb_token="0" * 64)
    assert dispatch.build_claims(**base)["agent_id"] == "013"
    for field_name, bad in (("agent_id", "008&x=1"), ("agent_id", "000"),
                            ("srcip", "45.77.10.021"), ("srcip", "evil.example"),
                            ("rb_token", "A" * 64), ("purpose", "other")):
        with pytest.raises(dispatch.DispatchError):
            dispatch.build_claims(**{**base, field_name: bad})


def test_engine_url_takes_only_a_validated_path():
    manifest = json.loads(open("seeds/playbook-p1-v1.json", encoding="utf-8").read())
    assert dispatch.engine_url(BASE_URL, manifest, "act") == BASE_URL + ACT_PATH
    assert dispatch.engine_url(BASE_URL, manifest, "rollback") == \
        BASE_URL + "/webhook/reflex-p1-rollback"
    for path in ("//evil.example", "https://evil.example/webhook/reflex-p1-act",
                 "/webhook/reflex-p1-act/../x", "/webhook/reflex-p1-act?x=1"):
        with pytest.raises(dispatch.DispatchError):
            dispatch.engine_url(BASE_URL, {**manifest, "act_webhook": path}, "act")


def test_header_bytes_and_http_client():
    claims = dispatch.build_claims(
        purpose="rollback", jti=dispatch.new_jti(), iat=1_800_000_000,
        run_id="3f2b8c1e-5d4a-4e7b-9c0a-1b2c3d4e5f60",
        incident_id="3f2b8c1e-5d4a-4e7b-9c0a-1b2c3d4e5f61", tenant_id=TENANT_ZERO_ID,
        tenant_slug="tenant0", agent_id="013", srcip=SRC, block_until=0,
        approver={"id": "3f2b8c1e-5d4a-4e7b-9c0a-1b2c3d4e5f62", "telegram_user_id": 7,
                  "channel": "telegram", "decided_at": "2026-12-13T10:00:00.000000Z"},
        rb_token="a" * 64)
    token = dispatch.encode_token(claims, Keys().dispatch_key)
    assert b64decode(token.split(".")[0]) == dispatch.HEADER_BYTES
    assert claims["aud"] == "reflex-p1-rollback"
    client = dispatch.new_client()
    assert client.follow_redirects is False and client.timeout.read == 10.0


# --------------------------------------------------------------------------
# DSP-008 sweep (startup and tick)
# --------------------------------------------------------------------------
async def test_startup_sweep_blocks_a_stale_approval_without_a_request(env):
    ids = env.approved(decided_ago_s=120)
    with EngineMock() as engine:
        result = await run_startup_sweep(env.worker.ctx, production_items())
    assert result["dispatch_freshness"] is True and engine.requests == []
    run = env.run(ids["run_id"])
    assert (run["state"], run["state_reason"]) == ("dispatch_blocked", "stale_approval")
    (*_h, actor_type, actor_id, _subj, payload), = env.events(ids["run_id"], "dispatch_blocked")
    assert (actor_id, payload["reason"]) == ("system:scheduler", "stale_approval")
    assert len(env.worker.notices()) == 1
    assert env.nonces(ids["run_id"]) == []


async def _dispatched(env, srcip: str = SRC) -> tuple[dict, tuple]:
    ids = env.approved(srcip)
    with EngineMock(script=(202,)):
        await env.dispatch()
    (nonce,) = env.nonces(ids["run_id"])
    return ids, nonce


def _claim(env, run_id: str, nonce: tuple, outcome: str = "accepted") -> None:
    nonce_id, jti = nonce[0], nonce[1]
    with env.super() as conn:
        conn.execute(
            "INSERT INTO reflex.nonce_claims (tenant_id, nonce_id, dispatch_jti, claim_jti,"
            " run_id, purpose, outcome, refusal_reason) VALUES (%s, %s, %s, %s, %s, 'act', %s,"
            " %s)", (TENANT_ZERO_ID, nonce_id, jti, "claim:" + jti, run_id, outcome,
                     None if outcome == "accepted" else "bad_state"))


@pytest.mark.parametrize(("claim", "late_s", "state"), [
    (None, 31, "dispatch_failed"),
    (None, 29, "dispatched"),
    ("accepted", 31, "dispatched"),
    ("refused", 31, "dispatch_failed"),
])
async def test_tick_sweep_fails_only_unclaimed_expired_nonces(env, claim, late_s, state):
    ids, nonce = await _dispatched(env)
    if claim is not None:
        _claim(env, ids["run_id"], nonce, claim)
    await env.worker.freeze(nonce[4] + dt.timedelta(seconds=late_s))
    result = await Scheduler(env.worker.ctx, production_steps()).tick()
    assert "dispatch_sweep" in result.ran and result.failed == []
    run = env.run(ids["run_id"])
    assert run["state"] == state
    failed = env.events(ids["run_id"], "dispatch_failed")
    if state == "dispatch_failed":
        (*_h, actor_id, _subj, payload), = failed
        assert payload == {"nonce_id": nonce[0], "purpose": "act",
                           "reason": "unclaimed_expired", "attempts": 1}
        assert run["state_reason"] == "unclaimed_expired"
        assert len(env.worker.notices()) == 1
    else:
        assert failed == [] and env.worker.notices() == []


# --------------------------------------------------------------------------
# NOTIFY wake-up (REQ-PERF-002 mechanism)
# --------------------------------------------------------------------------
async def test_notify_wakes_the_dispatcher_long_before_the_poll(env):
    dispatcher = env.make(poll_interval=60.0, sleep=asyncio.sleep)
    stop = asyncio.Event()
    with EngineMock(script=(202,)) as engine:
        task = asyncio.ensure_future(dispatcher.run(env.worker.ctx, stop))
        try:
            await asyncio.sleep(0.5)  # LISTEN is up and the first (empty) scan is done
            ids = env.approved()
            loop = asyncio.get_running_loop()
            started = loop.time()
            with env.super() as conn:
                conn.execute("NOTIFY reflex_dispatch")
            while env.run(ids["run_id"])["state"] != "dispatched":
                assert loop.time() - started < 5.0, "not dispatched within 5 s of the NOTIFY"
                await asyncio.sleep(0.05)
            await dispatcher.drain()
        finally:
            stop.set()
            await asyncio.wait_for(task, 10)
    assert dispatcher.wakeups >= 1 and len(engine.requests) == 1


def test_worker_wiring_includes_the_dispatch_sweep():
    assert "dispatch_freshness" in production_items()
    assert "dispatch_sweep" in production_steps()


# --------------------------------------------------------------------------
# Under marker wp15 (spec 13.5, QA ADV-N8N-21): end states that involve a claim
# --------------------------------------------------------------------------
@dataclass
class EngineApp:
    machine: object


@pytest.fixture
async def engine_app(env, make_machine):
    """The WP-15 machine app on the worker's database, with the worker's rollback ring.

    The claim revalidates the proposal (spec 5.6 act 11), so P1 is enabled for the
    test agent as it is in production."""
    machine = await make_machine(env=MACHINE_ENV, pool_size=2,
                                 rollback_ring_text=env.keys.ring_text)
    enable_p1(machine.db)
    return EngineApp(machine)


async def _engine_claim(app: EngineApp, recorded) -> None:
    """What the act workflow does first: claim the nonce of the request it received."""
    payload = recorded.bearer.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    key = app.machine.engine_keys[app.machine.ctx.engine_ring.active]
    response = await app.machine.client.post(
        CLAIM_PATH, content=b"{}",
        headers={"Authorization": "Bearer " + sign(claim_claims(claims), key),
                 "Content-Type": "application/json"})
    assert (response.status_code, response.json()) == (200, {"status": "claimed"})


@pytest.mark.wp15
@pytest.mark.at("AT-033")
async def test_claimed_jti_keeps_dispatched_after_a_409(env, engine_app):
    ids = env.approved()
    claimed = {}

    async def claim_on_first(recorded):
        if not claimed:
            await _engine_claim(engine_app, recorded)
            (nonce,) = env.nonces(ids["run_id"])
            claimed["at"] = env.worker.query(
                "SELECT claimed_at FROM reflex.nonce_claims WHERE nonce_id = %s", (nonce[0],))

    with EngineMock(script=(httpx.ReadTimeout("claimed, then stalled"), 409),
                    on_request=claim_on_first) as engine:
        await env.dispatch()
    assert len(engine.requests) == 2
    assert env.run(ids["run_id"])["state"] == "dispatched"
    (*_h, refused), = env.events(ids["run_id"], "dispatch_refused_by_engine")
    assert refused["http_status"] == 409
    assert env.events(ids["run_id"], "dispatch_failed") == [] and env.worker.notices() == []
    (nonce,) = env.nonces(ids["run_id"])
    assert env.worker.query("SELECT claimed_at FROM reflex.nonce_claims WHERE nonce_id = %s",
                            (nonce[0],)) == claimed["at"]


@pytest.mark.wp15
@pytest.mark.at("AT-033")
async def test_three_empty_200s_without_a_claim_end_in_dispatch_failed(env, engine_app):
    ids = env.approved()
    with EngineMock(script=(200, 200, 200)) as engine:
        await env.dispatch()
    assert len(engine.requests) == 3
    assert [a[2:] for a in env.attempts(ids["run_id"])] == [("unexpected_2xx", "empty_body")] * 3
    run = env.run(ids["run_id"])
    assert (run["state"], run["state_reason"]) == ("dispatch_failed", "retries_exhausted")
    assert len(env.worker.notices()) == 1
    assert engine_app.machine.ctx.sampler.kids_used() == {}  # n8n never claimed
    assert env.worker.query("SELECT count(*) FROM reflex.nonce_claims") == [(0,)]


@pytest.mark.wp15
@pytest.mark.at("AT-033")
async def test_unexpected_2xx_then_409_on_a_claimed_nonce_changes_nothing(env, engine_app):
    ids = env.approved()
    claimed = {}

    async def claim_on_first(recorded):
        if not claimed:
            await _engine_claim(engine_app, recorded)
            claimed["done"] = True

    with EngineMock(script=(200, 409), on_request=claim_on_first) as engine:
        await env.dispatch()
    assert len(engine.requests) == 2
    assert [a[2] for a in env.attempts(ids["run_id"])] == ["unexpected_2xx", "refused"]
    assert env.run(ids["run_id"])["state"] == "dispatched"
    assert env.events(ids["run_id"], "dispatch_failed") == [] and env.worker.notices() == []
