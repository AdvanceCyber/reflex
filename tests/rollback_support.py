"""Helpers for the rollback tests (WP-16): runs driven through the real act path to
``active`` (or ``callback_timeout``, ``failed``), the real rollback dispatcher against
the respx engine mock, and the real claim and callback endpoints, on one database.

Every rollback nonce, token and claim set in these tests is produced by
:func:`reflex.services.rollback.prepare_rollback` and decoded from the request the
engine mock received, exactly as the n8n rollback workflow sees it (spec 7.4).
Database time is frozen on both pools (worker and machine) so the 180 s and 300 s
timers are tested at their boundaries.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass, field
from typing import Any

from dispatch_support import TELEGRAM_USER_ID
from engine_support import Dispatched, EngineEnv, b64decode
from mocks.n8n_engine import ROLLBACK_PATH, EngineMock
from reflex.constants import TENANT_ZERO_ID
from reflex.services import rollback
from reflex.services.decisions import Decider, page_decider
from reflex.worker.scheduler import Scheduler, production_steps


@dataclass
class RollbackRequest:
    """One rollback request the engine mock received, decoded."""

    run_id: str
    nonce_id: str
    claims: dict = field(repr=False)
    dispatched: Dispatched = field(repr=False)


def telegram_decider(update_id: int = 1) -> Decider:
    """The Telegram requester the WP-17 poller builds for the test approver (6.4)."""
    return Decider(channel="telegram", presented_identifier=str(TELEGRAM_USER_ID),
                   actor_type="approver", actor_id=f"telegram:{TELEGRAM_USER_ID}",
                   telegram_user_id=TELEGRAM_USER_ID, telegram_update_id=update_id)


async def active(env: EngineEnv, srcip: str, **approved: Any) -> Dispatched:
    """A run taken through T5, an accepted act claim and a succeeded callback (T7)."""
    d = await env.dispatched(srcip, **approved)
    assert (await env.claim(d)).status_code == 200
    assert (await env.callback(d)).status_code == 200
    assert env.run(d.run_id)["state"] == "active"
    return d


async def claimed_act(env: EngineEnv, srcip: str) -> Dispatched:
    d = await env.dispatched(srcip)
    assert (await env.claim(d)).status_code == 200
    return d


async def tick(env: EngineEnv) -> None:
    result = await Scheduler(env.worker.ctx, production_steps()).tick()
    assert result.failed == [], result.failed


async def dispatch_rollbacks(env: EngineEnv, script=(202,)) -> list[RollbackRequest]:
    """One dispatcher scan and drain against the engine mock; the rollback requests seen."""
    dispatcher = env.dispatcher()
    try:
        with EngineMock(script=script) as engine:
            await dispatcher.scan(env.worker.ctx)
            await dispatcher.drain()
    finally:
        await dispatcher.close()
    seen = []
    for request in engine.requests:
        assert request.url.endswith(ROLLBACK_PATH), request.url
        assert request.body == b"{}"
        claims = json.loads(b64decode(request.bearer.split(".")[1]))
        (nonce_id,), = env.query("SELECT id::text FROM reflex.nonces WHERE jti = %s",
                                 (claims["jti"],))
        run_id = claims["run_id"]
        ids = {"run_id": run_id}
        seen.append(RollbackRequest(run_id, nonce_id, claims,
                                    Dispatched(ids=ids, nonce_id=nonce_id, claims=claims)))
    return seen


async def one_rollback(env: EngineEnv, script=(202,)) -> RollbackRequest:
    seen = await dispatch_rollbacks(env, script)
    assert len(seen) == 1, [s.run_id for s in seen]
    return seen[0]


async def request(env: EngineEnv, run_id: str, decider: Decider | None = None):
    """A rollback request through the service (page decider by default)."""
    async with env.worker.pool.connection() as conn, conn.transaction():
        return await rollback.request_rollback(conn, run_id, decider or telegram_decider(),
                                               test_mode=True)


def page(user_id: str) -> Decider:
    return page_decider(user_id)


def rollback_row(env: EngineEnv, run_id: str) -> dict:
    row = env.query("SELECT state, rollback_cycle, rollback_attempts, rollback_next_attempt_at,"
                    " state_reason FROM reflex.runs WHERE id = %s", (run_id,))[0]
    return dict(zip(("state", "cycle", "attempts", "next_at", "state_reason"), row,
                    strict=True))


def nonce_times(env: EngineEnv, nonce_id: str) -> tuple[dt.datetime, dt.datetime]:
    return env.query("SELECT issued_at, expires_at FROM reflex.nonces WHERE id = %s",
                     (nonce_id,))[0]


def kinds(env: EngineEnv, run_id: str) -> list[str]:
    return [e[1] for e in env.events(run_id=run_id)]


def db_now(env: EngineEnv) -> dt.datetime:
    return env.worker.db_now()


def operator_user(env: EngineEnv, username: str = "rbop") -> str:
    """A tenant-zero user with the operator role and no approver row (never signs in, so
    the hash is a fixed non-verifiable placeholder that satisfies the CHECK)."""
    (user_id,), = env.query(
        "INSERT INTO reflex.users (tenant_id, username, password_hash) VALUES (%s, %s,"
        " '$argon2id$v=19$m=65536,t=3,p=4$not-a-real-hash') RETURNING id::text",
        (TENANT_ZERO_ID, username))
    env.execute("INSERT INTO reflex.user_roles (tenant_id, user_id, role, granted_by)"
                " VALUES (%s, %s, 'operator', 'test')", (TENANT_ZERO_ID, user_id))
    return user_id


async def fail_cycle(env: EngineEnv, run_id: str, start: dt.datetime, *,
                     probe_early: bool = False, error: str = "ar_failed") -> dt.datetime:
    """Drive the six attempts of the run's current rollback cycle to failure through the
    real dispatcher, claim and callback (W-A45-01). With ``probe_early``, each retry that
    must wait 300 s is first probed 1 s early and must not go out. Returns the frozen
    database time of the sixth (failed) callback."""
    now = start
    for n in range(1, 7):
        await env.freeze(now)
        rb = await one_rollback(env)
        assert (rb.claims["purpose"], rb.run_id) == ("rollback", run_id)
        row = rollback_row(env, run_id)
        assert (row["state"], row["attempts"]) == ("rollback_dispatched", n)
        assert (await env.claim(rb.dispatched)).status_code == 200
        response = await env.callback(rb.dispatched, status="failed", error=error,
                                      wazuh_http_status=500, affected_agents=[],
                                      failed_agents=[rb.claims["agent_id"]])
        assert response.json() == {"status": "recorded", "applied": True}
        row = rollback_row(env, run_id)
        if n == 6:
            assert row["state"] == "rollback_failed"
            return now
        assert row["state"] == "rollback_pending"
        issued_at, _exp = nonce_times(env, rb.nonce_id)
        if n == 1:
            assert row["next_at"] == now  # attempt 2 at once
        else:
            assert row["next_at"] == issued_at + dt.timedelta(seconds=300)
            if probe_early:
                await env.freeze(row["next_at"] - dt.timedelta(seconds=1))
                assert await dispatch_rollbacks(env) == []
        now = row["next_at"]
    raise AssertionError("unreachable")
