"""Rollback and block expiry: T12 to T17 and rollback cycles (spec 4.2, 4.3, 4.4, 3.2,
5.5.1, 5.5.4, 5.10.4, 6.4, 6.6, 6.7) [REQ-RB-001, REQ-RB-002, REQ-RB-003, REQ-RB-004,
REQ-RB-005, REQ-RB-007, REQ-RB-008, REQ-DSP-005].

**T12, block expiry** (:func:`block_expiries`, scheduler tick and startup sweep): a
run in ``active``, ``callback_timeout`` or ``failed`` with a non-empty
``affected_agents`` whose ``block_expires_at <= now()`` moves to ``rollback_pending``
with actor ``system:block_expiry`` and ``block_expiry_triggered {block_expires_at}``.
Overdue blocks after a restart are the same query at startup `[REQ-RB-002]`. The path
needs no callback: a ``callback_timeout`` run unblocks with the stateless token
`[REQ-RB-007]`.

**T12 / T13, rollback request** (:func:`request_rollback`, the page form of 5.10.4 and
the Telegram ``r`` tap of 6.4): run row lock, the requester (an active approver of the
run's tenant; on the page also an operator of the tenant) → ``not_approver``, the
Telegram card-integrity hook when given, then the state (``active``,
``callback_timeout``, ``failed`` with affected agents, ``rollback_failed``) →
``invalid_state``. Accept writes one ``decisions`` row (decision ``rollback``, outcome
accepted) and ``rollback_requested {requested_by_type, requested_by_id, channel,
from_state}``; a refusal writes the ``decisions`` row and ``decision_refused`` and
changes nothing (a second press on a run already rolling back is ``invalid_state``,
A-51).

Both forms write the transition as one UPDATE inside the transaction: T12 sets
``rollback_attempts = 0`` and ``rollback_next_attempt_at = now()`` and leaves
``rollback_cycle`` alone; T13 (from ``rollback_failed``) also sets ``rollback_cycle =
rollback_cycle + 1`` in that same statement, which is the only cycle change
``runs_guard`` accepts (critic N-2, A-45). The card is re-rendered at priority 0 and
``NOTIFY reflex_dispatch`` wakes the dispatcher at commit.

**T14** (:func:`prepare_rollback`, the dispatcher): a ``rollback_pending`` run with
``rollback_next_attempt_at <= now()`` gets ``rollback_attempts + 1`` (n) and a new
rollback nonce ``(run, rollback, runs.rollback_cycle, n)``, so a T13 cycle never
collides with an earlier one. The token repeats the act token's claim set (5.5.1,
A-15): ``aud "reflex-p1-rollback"``, ``purpose "rollback"``, the act token's approver
object (read from the act nonce's ``claims_json``), ``block_until`` = the run's current
``block_expires_at`` and the rollback token recomputed with the run's
``rollback_key_id`` (5.5.4). No kill-switch check: removing a block is always allowed
`[REQ-DSP-005]`. ``rollback_dispatched {nonce_id, rollback_cycle, attempt}``; the HTTP
delivery of 4.4 starts after commit.

**T16 / T17** (:func:`finish_undelivered` after a delivery that ended unclaimed, and
:func:`rollback_timeouts` 180 s after the rollback claim or, if never claimed, after
the rollback nonce was issued): with fewer than 6 attempts in the cycle the run
returns to ``rollback_pending``, attempt 2 at once and attempts 3 to 6 no earlier than
the previous dispatch + 300 s (4.3, 5.7 step 5); at attempt 6 it becomes
``rollback_failed`` with ``rollback_failed {rollback_cycle, attempts 6, last_reason}``
and the escalation notice naming the agent and the address, with Roll back
`[REQ-RB-005]`. Failed rollback callbacks take the same path in
:mod:`reflex.services.callback`.

The rollback token is never stored, logged, rendered or ledgered `[REQ-RB-008]`:
``claims_json`` omits it (CHECK constraint) and it lives only in the bearer of
:class:`reflex.services.dispatch.Prepared`, whose ``repr`` hides it.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final
from uuid import UUID

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from reflex import logs
from reflex.constants import (
    ACTOR_BLOCK_EXPIRY,
    ACTOR_DISPATCHER,
    ACTOR_SCHEDULER,
    CALLBACK_TIMEOUT_S,
    CHANNEL_DISPATCH,
    CHANNEL_REFLEX,
    DECISION_ROLLBACK,
    DISPATCH_TOKEN_LIFETIME_S,
    EV_BLOCK_EXPIRY_TRIGGERED,
    EV_CALLBACK_TIMEOUT,
    EV_DISPATCH_FAILED,
    EV_ROLLBACK_DISPATCHED,
    EV_ROLLBACK_FAILED,
    EV_ROLLBACK_REQUESTED,
    OUTCOME_ACCEPTED,
    PURPOSE_ROLLBACK,
    ROLLBACK_MAX_ATTEMPTS,
    ROLLBACK_RETRY_DELAY_S,
    RUN_ACTIVE,
    RUN_CALLBACK_TIMEOUT,
    RUN_FAILED,
    RUN_ROLLBACK_DISPATCHED,
    RUN_ROLLBACK_FAILED,
    RUN_ROLLBACK_PENDING,
)
from reflex.crypto import rollback_token
from reflex.crypto.keyring import KeyRing
from reflex.db.tx import lock_run_async
from reflex.domain.states import require_transition
from reflex.ledger.append import LedgerAppendError, append_events_async
from reflex.ledger.canonical import format_timestamp, uuid_text
from reflex.ledger.events import Event
from reflex.services import callback, decisions, dispatch
from reflex.services.clock import db_now_async, now_sql
from reflex.services.decisions import Decider, DecisionResult, IntegrityCheck

log = logging.getLogger("reflex.rollback")

BATCH: Final = 100
INVALID_STATE: Final = "invalid_state"
REQUESTER_USER: Final = "user"          # page: requested_by_type "user", the user ID
REQUESTER_APPROVER: Final = "approver"  # Telegram: requested_by_type "approver", approvers.id
LAST_REASON_TIMEOUT: Final = "callback_timeout"
LAST_REASON_DISPATCH: Final = "dispatch_failed:{reason}"

#: States a rollback may be requested from (``failed`` only with affected agents).
REQUEST_STATES: Final = frozenset({RUN_ACTIVE, RUN_CALLBACK_TIMEOUT, RUN_FAILED,
                                   RUN_ROLLBACK_FAILED})
#: States block expiry acts on (``failed`` only with affected agents) [REQ-RB-002].
EXPIRY_STATES: Final = (RUN_ACTIVE, RUN_CALLBACK_TIMEOUT, RUN_FAILED)

_T12_SQL: Final = (
    "UPDATE reflex.runs SET state = 'rollback_pending', rollback_attempts = 0,"
    " rollback_next_attempt_at = %s WHERE id = %s"
)
_T13_SQL: Final = (  # one statement: runs_guard accepts the cycle change only here (N-2)
    "UPDATE reflex.runs SET state = 'rollback_pending', rollback_cycle = rollback_cycle + 1,"
    " rollback_attempts = 0, rollback_next_attempt_at = %s WHERE id = %s"
)
_T14_SQL: Final = (
    "UPDATE reflex.runs SET state = 'rollback_dispatched', rollback_attempts = %s WHERE id = %s"
)
_T16_SQL: Final = (
    "UPDATE reflex.runs SET state = 'rollback_pending', rollback_next_attempt_at = %s"
    " WHERE id = %s"
)
_T17_SQL: Final = (
    "UPDATE reflex.runs SET state = 'rollback_failed', state_reason = %s WHERE id = %s"
)
_OPERATOR_SQL: Final = (
    "SELECT 1 FROM reflex.user_roles WHERE tenant_id = %s AND user_id = %s AND role = 'operator'"
)
_APPROVAL_REF_SQL: Final = "SELECT id FROM reflex.approvals WHERE run_id = %s"
_CONTEXT_SQL: Final = (
    "SELECT t.slug, pv.manifest, n.claims_json"
    " FROM reflex.runs r JOIN reflex.tenants t ON t.id = r.tenant_id"
    " JOIN reflex.playbook_versions pv ON pv.id = r.playbook_version_id"
    " JOIN reflex.nonces n ON n.run_id = r.id AND n.purpose = 'act'"
    " WHERE r.id = %s"
)
_NONCE_INSERT_SQL: Final = (
    "INSERT INTO reflex.nonces (tenant_id, run_id, purpose, rollback_cycle, attempt, jti,"
    " claims_json, issued_at, expires_at)"
    " VALUES (%s, %s, 'rollback', %s, %s, %s, %s, %s, to_timestamp(%s)) RETURNING id"
)
_NONCE_SQL: Final = (
    "SELECT id, rollback_cycle, attempt, issued_at FROM reflex.nonces WHERE id = %s"
)
_CURRENT_NONCE_SQL: Final = (
    "SELECT n.id, n.rollback_cycle, n.attempt, n.issued_at, c.claimed_at"
    " FROM reflex.nonces n LEFT JOIN reflex.nonce_claims c ON c.nonce_id = n.id"
    " AND c.outcome = 'accepted'"
    " WHERE n.run_id = %s AND n.purpose = 'rollback' AND n.rollback_cycle = %s"
    " AND n.attempt = %s"
)
_CLAIMED_SQL: Final = (
    "SELECT 1 FROM reflex.nonce_claims WHERE nonce_id = %s AND outcome = 'accepted'"
)
_HAS_RECEIPT_SQL: Final = "SELECT 1 FROM reflex.callback_receipts WHERE nonce_id = %s"
_NOTICE_SQL: Final = (
    "INSERT INTO reflex.telegram_messages (tenant_id, kind, run_id, chat_id, desired_text,"
    " priority) VALUES (%s, 'notice', %s, %s, %s, 2)"
)


# --------------------------------------------------------------------------
# Shared pieces
# --------------------------------------------------------------------------
def _snapshot(run: Mapping[str, Any]) -> Mapping[str, Any]:
    action = run.get("action")
    return action if isinstance(action, Mapping) else {}


def rollback_allowed(state: str, affected_agents: Any) -> bool:
    """4.2 T12/T13 sources: ``active``, ``callback_timeout``, ``rollback_failed``, and
    ``failed`` with a non-empty ``affected_agents`` (A-08) [REQ-RB-003]."""
    if state not in REQUEST_STATES:
        return False
    return state != RUN_FAILED or bool(affected_agents)


def _event(event_type: str, run: Mapping[str, Any], actor_type: str, actor_id: str,
           payload: dict[str, Any]) -> Event:
    return Event(event_type=event_type, tenant_id=run["tenant_id"], actor_type=actor_type,
                 actor_id=actor_id, subject={"run_id": uuid_text(run["id"])}, payload=payload)


async def _notify_dispatcher(conn: psycopg.AsyncConnection) -> None:
    """``NOTIFY reflex_dispatch`` (delivered at commit): the dispatcher picks the run up
    at once instead of at its next 1 s poll."""
    await conn.execute(sql.SQL("NOTIFY {}").format(sql.Identifier(CHANNEL_DISPATCH)))


async def enter_pending(conn: psycopg.AsyncConnection, run: Mapping[str, Any], event: Event,
                        *, now: dt.datetime, test_mode: bool) -> None:
    """T12 or T13 for a locked run inside the caller's transaction (state already checked).

    The column writes are the transition UPDATE itself (4.2); the card edit and the
    ledger append (lock last) follow in the same transaction.
    """
    target = RUN_ROLLBACK_PENDING
    require_transition(run["state"], target)
    statement = _T13_SQL if run["state"] == RUN_ROLLBACK_FAILED else _T12_SQL
    await conn.execute(statement, (now, run["id"]))
    await callback.edit_card(conn, run["id"], test_mode=test_mode)
    await append_events_async(conn, event)
    await _notify_dispatcher(conn)


async def _retry_or_fail(conn: psycopg.AsyncConnection, run: Mapping[str, Any],
                         nonce: Mapping[str, Any], first: Event, *, last_reason: str,
                         now: dt.datetime, chat_id: int, test_mode: bool, actor_type: str,
                         actor_id: str, retry_notice: str | None = None) -> str:
    """T16 (attempts in the cycle < 6) or T17 (attempt 6), for a locked run whose current
    rollback nonce is ``nonce``; ``first`` is the T16 event. Returns the new state."""
    if run["rollback_attempts"] < ROLLBACK_MAX_ATTEMPTS:  # T16 [REQ-RB-005]
        require_transition(run["state"], RUN_ROLLBACK_PENDING)
        if nonce["attempt"] == 1:
            next_at = now  # the first retry goes out on re-entry
        else:
            next_at = max(now, nonce["issued_at"] + dt.timedelta(seconds=ROLLBACK_RETRY_DELAY_S))
        await conn.execute(_T16_SQL, (next_at, run["id"]))
        if retry_notice is not None:
            await conn.execute(_NOTICE_SQL, (run["tenant_id"], run["id"], chat_id,
                                             dispatch.NOTICE_PREFIX + retry_notice))
        await callback.edit_card(conn, run["id"], test_mode=test_mode)
        await append_events_async(conn, first)
        await _notify_dispatcher(conn)
        return RUN_ROLLBACK_PENDING
    require_transition(run["state"], RUN_ROLLBACK_FAILED)  # T17
    await conn.execute(_T17_SQL, (last_reason, run["id"]))
    snapshot = _snapshot(run)
    await callback.rollback_notice(conn, run, callback.ROLLBACK_FAILED_NOTICE.format(
        srcip=snapshot.get("srcip") or run["srcip"],
        agent_id=snapshot.get("agent_id") or run["agent_id"]), chat_id=chat_id)
    await callback.edit_card(conn, run["id"], test_mode=test_mode)
    await append_events_async(conn, [first, _event(
        EV_ROLLBACK_FAILED, run, actor_type, actor_id,
        {"rollback_cycle": int(run["rollback_cycle"]),
         "attempts": int(run["rollback_attempts"]), "last_reason": last_reason})])
    return RUN_ROLLBACK_FAILED


@dataclass
class BatchOutcome:
    """Runs a batch moved; append failures as ``(run_id, sqlstate)``."""

    done: list[str] = field(default_factory=list)
    append_failures: list[tuple[str, str | None]] = field(default_factory=list)


async def _batch(pool: AsyncConnectionPool, run_ids: list[str], step: Any, context: str,
                 log_event: str, **kwargs: Any) -> BatchOutcome:
    outcome = BatchOutcome()
    for run_id in run_ids:
        try:
            async with pool.connection() as conn, conn.transaction():
                done = await step(conn, run_id, **kwargs)
        except LedgerAppendError as exc:
            logs.log_event(log, "ledger_append_failed", logging.ERROR,
                           sqlstate=exc.sqlstate or "", context=context, run_id=run_id)
            outcome.append_failures.append((run_id, exc.sqlstate))
            continue
        if done:
            outcome.done.append(run_id)
            logs.log_event(log, log_event, logging.INFO, run_id=run_id)
    return outcome


# --------------------------------------------------------------------------
# T12: block expiry (scheduler tick and startup sweep) [REQ-RB-002, REQ-RB-007]
# --------------------------------------------------------------------------
def _due_blocks_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT id FROM reflex.runs WHERE state = ANY(%s) AND block_expires_at <= {now}"
        " AND (state <> 'failed' OR pg_catalog.cardinality(affected_agents) > 0)"
        " ORDER BY block_expires_at, id LIMIT %s"
    ).format(now=now_sql(test_mode))


async def expire_block_one(conn: psycopg.AsyncConnection, run_id: UUID | str, *,
                           test_mode: bool) -> bool:
    """T12 at ``block_expires_at`` for one run, re-checked under the run lock."""
    run = await lock_run_async(conn, run_id)
    if run is None or run["state"] not in EXPIRY_STATES \
            or not rollback_allowed(run["state"], run["affected_agents"]):
        return False
    now = await db_now_async(conn, test_mode)
    expires = run["block_expires_at"]
    if expires is None or expires > now:
        return False
    await enter_pending(conn, run, _event(
        EV_BLOCK_EXPIRY_TRIGGERED, run, "system", ACTOR_BLOCK_EXPIRY,
        {"block_expires_at": format_timestamp(expires)}), now=now, test_mode=test_mode)
    return True


async def block_expiries(pool: AsyncConnectionPool, *, test_mode: bool,
                         limit: int = BATCH) -> BatchOutcome:
    """T12 for every block at or past ``block_expires_at``, one transaction per run."""
    async with pool.connection() as conn:
        cur = await conn.execute(_due_blocks_sql(test_mode), (list(EXPIRY_STATES), limit))
        due = [str(r[0]) for r in await cur.fetchall()]
    return await _batch(pool, due, expire_block_one, "T12", "block_expiry_triggered",
                        test_mode=test_mode)


# --------------------------------------------------------------------------
# T12 / T13: rollback request (page 5.10.4, Telegram 6.4) [REQ-RB-003]
# --------------------------------------------------------------------------
async def _may_request(conn: psycopg.AsyncConnection, run: Mapping[str, Any],
                       decider: Decider) -> tuple[bool, dict[str, Any] | None]:
    """``(allowed, approver row)``: an active approver of the tenant; on the page also an
    operator of the tenant (5.10.4). Telegram requesters must be approvers (6.4 step 2)."""
    approver = await decisions._approver(conn, run["tenant_id"], decider)
    if approver is not None:
        return True, approver
    if decider.reflex_user_id is not None:
        cur = await conn.execute(_OPERATOR_SQL, (run["tenant_id"], decider.reflex_user_id))
        if await cur.fetchone() is not None:
            return True, None
    return False, None


NOT_RECORDED_TEXT: Final = (
    "Not recorded: ledger failure. The block ends at {expires}, or remove it by hand"
    ' (runbook "Manual unblock under ledger append failure").'
)
_BLOCK_EXPIRES_SQL: Final = "SELECT block_expires_at FROM reflex.runs WHERE id = %s"


async def block_expires_at(conn: psycopg.AsyncConnection, run_id: UUID | str
                           ) -> dt.datetime | None:
    """``runs.block_expires_at`` (a read only; used when the rollback could not be recorded)."""
    cur = await conn.execute(_BLOCK_EXPIRES_SQL, (str(run_id),))
    row = await cur.fetchone()
    return row[0] if row else None


def not_recorded_text(expires_at: dt.datetime | None) -> str:
    """The 12.5.1 step 5 sentence for a Roll back request that a ledger failure refused."""
    when = ("its expiry" if expires_at is None
            else expires_at.astimezone(dt.UTC).strftime("%Y-%m-%d %H:%M:%S UTC"))
    return NOT_RECORDED_TEXT.format(expires=when)


def outcome_text(result: DecisionResult) -> str:
    """The 409 sentence of 5.10.4 / the 6.4 answer for a refused rollback."""
    if result.reason == INVALID_STATE:
        return f"Rollback is not available in state {result.run_state}."
    return result.text


async def request_rollback(conn: psycopg.AsyncConnection, run_id: UUID | str, decider: Decider,
                           *, test_mode: bool, integrity: IntegrityCheck | None = None
                           ) -> DecisionResult | None:
    """One rollback request inside the caller's transaction; ``None`` if no such run.

    ``integrity`` is the Telegram card check of 6.5 (WP-17); the page passes none.
    """
    run = await lock_run_async(conn, run_id)
    if run is None:
        return None
    now = await db_now_async(conn, test_mode)
    cur = await conn.execute(_APPROVAL_REF_SQL, (run["id"],))
    row = await cur.fetchone()
    approval = None if row is None else {"id": row[0]}
    allowed, approver = await _may_request(conn, run, decider)
    if not allowed:
        return await decisions._refuse(conn, run, approval, decider, None, DECISION_ROLLBACK,
                                       decisions.NOT_APPROVER, now)
    if integrity is not None:
        reason = await integrity(conn, run)
        if reason is not None:
            return await decisions._refuse(conn, run, approval, decider, approver,
                                           DECISION_ROLLBACK, reason, now)
    if not rollback_allowed(run["state"], run["affected_agents"]):
        return await decisions._refuse(conn, run, approval, decider, approver,
                                       DECISION_ROLLBACK, INVALID_STATE, now)

    if decider.channel == CHANNEL_REFLEX:
        by_type, by_id = REQUESTER_USER, str(decider.reflex_user_id)
    else:
        assert approver is not None  # Telegram requesters are approvers
        by_type, by_id = REQUESTER_APPROVER, str(approver["id"])
    decision_id = await decisions._decision_row(conn, run, approval, decider, approver,
                                                DECISION_ROLLBACK, OUTCOME_ACCEPTED, None, now)
    await enter_pending(conn, run, _event(
        EV_ROLLBACK_REQUESTED, run, decider.actor_type, decider.actor_id,
        {"requested_by_type": by_type, "requested_by_id": by_id, "channel": decider.channel,
         "from_state": run["state"]}), now=now, test_mode=test_mode)
    return DecisionResult(OUTCOME_ACCEPTED, None, decision_id, uuid_text(run["id"]),
                          RUN_ROLLBACK_PENDING)


# --------------------------------------------------------------------------
# T14: rollback dispatch (dispatcher) [REQ-RB-004, REQ-RB-005]
# --------------------------------------------------------------------------
def due_sql(test_mode: bool) -> sql.Composed:
    """``rollback_pending`` runs whose next attempt is due (the dispatcher's poll)."""
    return sql.SQL(
        "SELECT id FROM reflex.runs WHERE state = 'rollback_pending'"
        " AND rollback_next_attempt_at <= {now}"
        " ORDER BY rollback_next_attempt_at, id LIMIT %s"
    ).format(now=now_sql(test_mode))


async def due_run_ids(conn: psycopg.AsyncConnection, *, test_mode: bool,
                      limit: int = BATCH) -> list[str]:
    cur = await conn.execute(due_sql(test_mode), (limit,))
    return [str(r[0]) for r in await cur.fetchall()]


async def prepare_rollback(conn: psycopg.AsyncConnection, run_id: UUID | str, *,
                           dispatch_key: bytes, rollback_ring: KeyRing, base_url: str,
                           test_mode: bool) -> dispatch.Prepared | None:
    """T14 for one run inside the caller's open transaction; ``None`` if not due.

    Raises :class:`reflex.services.dispatch.DispatchError` (the caller rolls back)
    when the snapshot, the manifest, the act claims or the run's rollback kid cannot
    be used; nothing is signed or sent then.
    """
    run = await lock_run_async(conn, run_id)
    if run is None or run["state"] != RUN_ROLLBACK_PENDING:
        return None
    now = await db_now_async(conn, test_mode)
    next_at = run["rollback_next_attempt_at"]
    if next_at is None or next_at > now:
        return None
    attempt = int(run["rollback_attempts"]) + 1
    if attempt > ROLLBACK_MAX_ATTEMPTS:
        raise dispatch.DispatchError("rollback_pending with six attempts in the cycle")

    cur = await conn.execute(_CONTEXT_SQL, (run["id"],))
    context = await cur.fetchone()
    if context is None:
        raise dispatch.DispatchError("rollback run has no act nonce")
    tenant_slug, manifest, act_claims_json = context
    try:
        act_claims = json.loads(act_claims_json)
    except ValueError:
        raise dispatch.DispatchError("act claims_json is not JSON") from None
    approver = act_claims.get("approver") if isinstance(act_claims, dict) else None
    if not isinstance(approver, dict):
        raise dispatch.DispatchError("act claims carry no approver object")
    url = dispatch.engine_url(base_url, manifest, PURPOSE_ROLLBACK)
    snapshot = _snapshot(run)
    agent_id = dispatch.validate_agent_id(snapshot.get("agent_id"))
    srcip = dispatch.validate_srcip(snapshot.get("srcip"))
    expires = run["block_expires_at"]
    if expires is None:  # CHECK from dispatched on; defence in depth
        raise dispatch.DispatchError("run has no block_expires_at")
    try:
        rb_token = rollback_token.for_run(rollback_ring, run["rollback_key_id"], run["id"],
                                          srcip, agent_id)
    except rollback_token.RollbackTokenError as exc:
        raise dispatch.DispatchError(f"rollback token unavailable: {exc}") from None

    iat = dispatch.epoch_seconds(now)
    exp = iat + DISPATCH_TOKEN_LIFETIME_S
    jti = dispatch.new_jti()
    claims = dispatch.build_claims(
        purpose=PURPOSE_ROLLBACK, jti=jti, iat=iat, run_id=run["id"],
        incident_id=run["incident_id"], tenant_id=run["tenant_id"], tenant_slug=tenant_slug,
        agent_id=agent_id, srcip=srcip, block_until=dispatch.epoch_seconds(expires),
        approver=approver, rb_token=rb_token)
    stored = dispatch.claims_json(claims)
    bearer = dispatch.encode_token(claims, dispatch_key)

    cycle = int(run["rollback_cycle"])
    cur = await conn.execute(_NONCE_INSERT_SQL, (run["tenant_id"], run["id"], cycle, attempt,
                                                 jti, stored, now, exp))
    nonce_id = (await cur.fetchone())[0]
    require_transition(run["state"], RUN_ROLLBACK_DISPATCHED)
    await conn.execute(_T14_SQL, (attempt, run["id"]))
    await callback.edit_card(conn, run["id"], test_mode=test_mode)
    await append_events_async(conn, _event(
        EV_ROLLBACK_DISPATCHED, run, "system", ACTOR_DISPATCHER,
        {"nonce_id": uuid_text(nonce_id), "rollback_cycle": cycle, "attempt": attempt}))
    return dispatch.Prepared(run_id=uuid_text(run["id"]), tenant_id=uuid_text(run["tenant_id"]),
                             nonce_id=uuid_text(nonce_id), url=url, bearer=bearer,
                             remaining_s=exp - now.timestamp(), srcip=srcip,
                             agent_id=agent_id, purpose=PURPOSE_ROLLBACK)


async def finish_undelivered(conn: psycopg.AsyncConnection, prepared: dispatch.Prepared,
                             reason: str, attempts: int, *, chat_id: int,
                             test_mode: bool) -> tuple[bool, bool]:
    """End of a rollback delivery without delivery (4.4): ``(moved, claimed)``.

    An accepted claim leaves the run to the 180 s callback timer. Otherwise, if the
    nonce is still the current attempt of the current cycle, T16 (or T17 at attempt
    6) with ``dispatch_failed {purpose rollback}``.
    """
    run = await lock_run_async(conn, prepared.run_id)
    if run is None:
        return False, False
    cur = await conn.execute(_CLAIMED_SQL, (prepared.nonce_id,))
    if await cur.fetchone() is not None:
        return False, True
    async with conn.cursor(row_factory=dict_row) as dcur:
        await dcur.execute(_NONCE_SQL, (prepared.nonce_id,))
        nonce = await dcur.fetchone()
    if nonce is None or run["state"] != RUN_ROLLBACK_DISPATCHED \
            or nonce["rollback_cycle"] != run["rollback_cycle"] \
            or nonce["attempt"] != run["rollback_attempts"]:
        return False, False
    now = await db_now_async(conn, test_mode)
    snapshot = _snapshot(run)
    first = _event(EV_DISPATCH_FAILED, run, "system", ACTOR_DISPATCHER,
                   {"nonce_id": prepared.nonce_id, "purpose": PURPOSE_ROLLBACK,
                    "reason": reason, "attempts": attempts})
    notice = dispatch.FAILED_NOTICE.format(
        srcip=snapshot.get("srcip") or run["srcip"],
        agent_id=snapshot.get("agent_id") or run["agent_id"], reason=reason,
        short=dispatch.short_run(run["id"]))
    await _retry_or_fail(conn, run, nonce, first,
                         last_reason=LAST_REASON_DISPATCH.format(reason=reason), now=now,
                         chat_id=chat_id, test_mode=test_mode, actor_type="system",
                         actor_id=ACTOR_DISPATCHER, retry_notice=notice)
    return True, False


# --------------------------------------------------------------------------
# T16 / T17 by timeout: 180 s after the rollback claim, or after issue if never claimed
# --------------------------------------------------------------------------
def _timeouts_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT r.id FROM reflex.runs r JOIN reflex.nonces n ON n.run_id = r.id"
        " AND n.purpose = 'rollback' AND n.rollback_cycle = r.rollback_cycle"
        " AND n.attempt = r.rollback_attempts"
        " LEFT JOIN reflex.nonce_claims c ON c.nonce_id = n.id AND c.outcome = 'accepted'"
        " WHERE r.state = 'rollback_dispatched'"
        " AND coalesce(c.claimed_at, n.issued_at) + make_interval(secs => %s) <= {now}"
        " AND NOT EXISTS (SELECT 1 FROM reflex.callback_receipts b WHERE b.nonce_id = n.id)"
        " ORDER BY coalesce(c.claimed_at, n.issued_at), r.id LIMIT %s"
    ).format(now=now_sql(test_mode))


async def timeout_one(conn: psycopg.AsyncConnection, run_id: UUID | str, *, chat_id: int,
                      test_mode: bool) -> bool:
    """T16/T17 by timeout for one run, re-checked under the run lock (4.3 "Callback
    (rollback)": rollback ``claimed_at``, or the nonce's ``issued_at`` if never claimed)."""
    run = await lock_run_async(conn, run_id)
    if run is None or run["state"] != RUN_ROLLBACK_DISPATCHED:
        return False
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_CURRENT_NONCE_SQL, (run["id"], run["rollback_cycle"],
                                               run["rollback_attempts"]))
        nonce = await cur.fetchone()
    if nonce is None:
        return False
    started = nonce["claimed_at"] or nonce["issued_at"]
    now = await db_now_async(conn, test_mode)
    if started + dt.timedelta(seconds=CALLBACK_TIMEOUT_S) > now:
        return False
    cur2 = await conn.execute(_HAS_RECEIPT_SQL, (nonce["id"],))
    if await cur2.fetchone() is not None:
        return False
    first = _event(EV_CALLBACK_TIMEOUT, run, "system", ACTOR_SCHEDULER,
                   {"nonce_id": uuid_text(nonce["id"]), "purpose": PURPOSE_ROLLBACK,
                    "started_at": format_timestamp(started)})
    await _retry_or_fail(conn, run, nonce, first, last_reason=LAST_REASON_TIMEOUT, now=now,
                         chat_id=chat_id, test_mode=test_mode, actor_type="system",
                         actor_id=ACTOR_SCHEDULER)
    return True


async def rollback_timeouts(pool: AsyncConnectionPool, *, chat_id: int, test_mode: bool,
                            limit: int = BATCH) -> BatchOutcome:
    """T16/T17 for every rollback attempt whose callback is 180 s overdue [REQ-RB-005]."""
    async with pool.connection() as conn:
        cur = await conn.execute(_timeouts_sql(test_mode), (CALLBACK_TIMEOUT_S, limit))
        due = [str(r[0]) for r in await cur.fetchall()]
    return await _batch(pool, due, timeout_one, "T16", "rollback_callback_timeout",
                        chat_id=chat_id, test_mode=test_mode)
