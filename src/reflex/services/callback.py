"""``POST /api/engine/callback`` and the act callback timeout (spec 5.7, 5.5.3, 4.2 T7 to
T11 and T15 to T17, 4.3, 6.6, 6.7) [REQ-CB-001, REQ-CB-002, REQ-CB-003, REQ-CB-004,
REQ-RB-002, REQ-RB-005, REQ-RB-006, REQ-RB-007, REQ-TG-011, REQ-TG-012].

The route verifies the token with :func:`reflex.crypto.jwt_profile.verify_engine_token`
(audience ``reflex-engine-callback``); ``dispatch_jti = jti[3:]``.

**Step A** (:func:`parse_claims`): the custom claims against the 5.5.3 types. A
failure is 422 ``{"error":"invalid_request","fields":[<claim names>]}`` with no
ledger entry: the credential is valid, the content is malformed (A-13).

**Step B** (:func:`record`, one transaction): nonce lookup (none →
``callback_refused(unknown_nonce)`` under A-14, 409), the run row ``FOR UPDATE``,
then the binding checks, first failure wins, each ledgered as ``callback_refused``:
``duplicate`` (a receipt for this ``callback_jti`` or nonce), ``unclaimed`` (no
accepted claim), ``run_mismatch``, ``purpose_mismatch``, ``rollback_token_mismatch``
(422 ``{"error":"invalid_rollback_token"}``) and ``bad_state`` (the 5.7 state table:
act callbacks apply in ``dispatched`` and late in ``callback_timeout``, are recorded
without effect once a rollback started `[REQ-CB-004]`; rollback callbacks apply only
for the current attempt of the current cycle, A-30). Then one ``callback_receipts``
row, the state change when applied, ``callback_received`` and any follow-up event,
the card edit (priority 0, buttons per 6.6) and the T17 escalation notice, all in the
same transaction; 200 ``{"status":"recorded","applied":true|false}``.

``completed_at`` (n8n's time of the Wazuh response, A-16) is stored as sent; for
state purposes it is clamped to ``[claimed_at − 30 s, now() + 30 s]``, and outside
that range ``now()`` is used and ``completed_at_clamped`` logged (4.3).

A ``succeeded`` callback means only that the Wazuh manager accepted the command
for the listed agents; Reflex never claims agent-side execution `[REQ-CB-001,
REQ-RB-006]`.

**T9** (:func:`callback_timeouts`, scheduler tick and startup sweep): a
``dispatched`` run whose act claim was accepted at least 180 s ago and that has no
receipt becomes ``callback_timeout``, with ``callback_timeout`` in the ledger, the
card edited with Roll back, and the "Outcome unknown" notice with Roll back
`[REQ-CB-002]`. The rollback timeout (T16 and T17 after 180 s) is
:func:`reflex.services.rollback.rollback_timeouts`.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from reflex import logs
from reflex.constants import (
    ACTOR_SCHEDULER,
    AGENT_ID_RE,
    CALLBACK_STATUSES,
    CALLBACK_SUCCEEDED,
    CALLBACK_TIMEOUT_S,
    CHANNEL_DISPATCH,
    COMPLETED_AT_CLAMP_S,
    EV_CALLBACK_RECEIVED,
    EV_CALLBACK_REFUSED,
    EV_CALLBACK_TIMEOUT,
    EV_ROLLBACK_COMPLETED,
    EV_ROLLBACK_FAILED,
    NONCE_PURPOSES,
    PURPOSE_ACT,
    ROLLBACK_MAX_ATTEMPTS,
    ROLLBACK_RETRY_DELAY_S,
    RUN_ACTIVE,
    RUN_CALLBACK_TIMEOUT,
    RUN_DISPATCHED,
    RUN_FAILED,
    RUN_ROLLBACK_DISPATCHED,
    RUN_ROLLBACK_FAILED,
    RUN_ROLLBACK_PENDING,
    RUN_ROLLED_BACK,
    TENANT_ZERO_ID,
)
from reflex.crypto import rollback_token
from reflex.crypto.jwt_profile import CALLBACK_JTI_PREFIX
from reflex.crypto.keyring import KeyRing
from reflex.db.tx import lock_run_async
from reflex.domain.states import require_transition
from reflex.domain.text import format_utc
from reflex.ledger.append import LedgerAppendError, append_events_async
from reflex.ledger.canonical import format_timestamp, uuid_text
from reflex.ledger.events import Event
from reflex.services.claim import UUID_RE, token_matches
from reflex.services.clock import db_now_async, now_sql
from reflex.telegram import cards

log = logging.getLogger("reflex.callback")

ACTOR_TYPE: Final = "machine"
MAX_AGENTS: Final = 100
MAX_ERROR_CHARS: Final = 200
LAST_REASON_ERROR_CHARS: Final = 100
MAX_COMPLETED_AT: Final = 253_402_300_799  # 9999-12-31T23:59:59Z
TIMEOUT_BATCH: Final = 100

# Refusal reasons (3.8, 5.7).
R_UNKNOWN_NONCE: Final = "unknown_nonce"
R_DUPLICATE: Final = "duplicate"
R_UNCLAIMED: Final = "unclaimed"
R_RUN_MISMATCH: Final = "run_mismatch"
R_PURPOSE_MISMATCH: Final = "purpose_mismatch"
R_TOKEN_MISMATCH: Final = "rollback_token_mismatch"
R_BAD_STATE: Final = "bad_state"

# Act states where a callback is recorded only (REQ-CB-004).
ACT_RECORD_ONLY_STATES: Final = frozenset({RUN_ROLLBACK_PENDING, RUN_ROLLBACK_DISPATCHED,
                                           RUN_ROLLED_BACK, RUN_ROLLBACK_FAILED})

# 6.7 notices (prefix "Reflex notice: ").
NOTICE_PREFIX: Final = "Reflex notice: "
TIMEOUT_NOTICE: Final = ("Outcome unknown: verify on agent {agent_id} for {srcip}. Auto-unblock"
                         " at {block_expires_at}.")
ROLLBACK_FAILED_NOTICE: Final = ("ROLLBACK FAILED for {srcip} on agent {agent_id} after 6"
                                 " attempts. Check the agent; Roll back retries.")

# Claim order for the 422 field list.
CLAIM_FIELDS: Final = ("run_id", "purpose", "dispatch_jti", "rollback_token", "status",
                       "wazuh_http_status", "affected_agents", "failed_agents", "error",
                       "completed_at")

_NONCE_SQL: Final = (
    "SELECT id, tenant_id, run_id, purpose, rollback_cycle, attempt, issued_at, expires_at"
    " FROM reflex.nonces WHERE jti = %s"
)
_RUN_TENANT_SQL: Final = "SELECT tenant_id FROM reflex.runs WHERE id = %s"
_RECEIPT_SQL: Final = (
    "SELECT 1 FROM reflex.callback_receipts WHERE callback_jti = %s OR nonce_id = %s"
)
_CLAIM_SQL: Final = (
    "SELECT claimed_at FROM reflex.nonce_claims WHERE nonce_id = %s AND outcome = 'accepted'"
)
_INSERT_RECEIPT_SQL: Final = (
    "INSERT INTO reflex.callback_receipts (tenant_id, callback_jti, nonce_id, run_id, purpose,"
    " status, wazuh_http_status, affected_agents, failed_agents, error, completed_at, late,"
    " applied, received_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, to_timestamp(%s),"
    " %s, %s, %s)"
)
_ACT_ACTIVE_SQL: Final = (
    "UPDATE reflex.runs SET state = 'active', block_started_at = %s, block_expires_at = %s,"
    " affected_agents = %s, failed_agents = %s, wazuh_http_status = %s WHERE id = %s"
)
_ACT_FAILED_SQL: Final = (
    "UPDATE reflex.runs SET state = 'failed', affected_agents = %s, failed_agents = %s,"
    " wazuh_http_status = %s WHERE id = %s"
)
_ROLLED_BACK_SQL: Final = "UPDATE reflex.runs SET state = 'rolled_back' WHERE id = %s"
_ROLLBACK_RETRY_SQL: Final = (
    "UPDATE reflex.runs SET state = 'rollback_pending', rollback_next_attempt_at = %s"
    " WHERE id = %s"
)
_ROLLBACK_FAILED_SQL: Final = (
    "UPDATE reflex.runs SET state = 'rollback_failed', state_reason = %s WHERE id = %s"
)
_TIMEOUT_RUN_SQL: Final = "UPDATE reflex.runs SET state = 'callback_timeout' WHERE id = %s"
_CARD_SQL: Final = (
    "SELECT id FROM reflex.telegram_messages WHERE run_id = %s AND kind = 'card' FOR UPDATE"
)
_CARD_EDIT_SQL: Final = (
    "UPDATE reflex.telegram_messages SET desired_text = %s, desired_buttons = %s::jsonb,"
    " desired_version = desired_version + 1, priority = 0, next_attempt_at = now(),"
    " updated_at = now() WHERE id = %s"
)
_NOTICE_SQL: Final = (
    "INSERT INTO reflex.telegram_messages (tenant_id, kind, run_id, chat_id, desired_text,"
    " desired_buttons, priority) VALUES (%s, 'notice', %s, %s, %s, %s::jsonb, 2)"
)
_ACT_NONCE_SQL: Final = (
    "SELECT n.id, c.claimed_at FROM reflex.nonces n JOIN reflex.nonce_claims c"
    " ON c.nonce_id = n.id AND c.outcome = 'accepted'"
    " WHERE n.run_id = %s AND n.purpose = 'act'"
)
_HAS_RECEIPT_SQL: Final = "SELECT 1 FROM reflex.callback_receipts WHERE nonce_id = %s"


# --------------------------------------------------------------------------
# Step A: custom claims (5.5.3, A-13)
# --------------------------------------------------------------------------
class InvalidCallback(ValueError):
    """Malformed callback content: 422 with the claim names, no ledger entry."""

    def __init__(self, fields: Sequence[str]) -> None:
        super().__init__(",".join(fields))
        self.fields = list(fields)


@dataclass(frozen=True)
class CallbackRequest:
    """The verified, validated callback claims."""

    callback_jti: str
    dispatch_jti: str
    run_id: str
    purpose: str
    status: str
    wazuh_http_status: int
    affected_agents: tuple[str, ...]
    failed_agents: tuple[str, ...]
    error: str
    completed_at: int
    rollback_token: str = field(default="", repr=False)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _agents_ok(value: Any) -> bool:
    return isinstance(value, list) and len(value) <= MAX_AGENTS and all(
        isinstance(a, str) and AGENT_ID_RE.fullmatch(a) for a in value)


def parse_claims(claims: Mapping[str, Any]) -> CallbackRequest:
    """Step A: :class:`InvalidCallback` names every malformed claim, in claim order."""
    jti = str(claims["jti"])  # the profile checked "cb:" + ^[A-Za-z0-9_-]{22,64}$
    dispatch_jti = jti[len(CALLBACK_JTI_PREFIX):]
    checks = {
        "run_id": lambda v: isinstance(v, str) and UUID_RE.fullmatch(v) is not None,
        "purpose": lambda v: v in NONCE_PURPOSES,
        "rollback_token": lambda v: isinstance(v, str)
        and rollback_token.TOKEN_RE.fullmatch(v) is not None,
        "status": lambda v: v in CALLBACK_STATUSES,
        "wazuh_http_status": lambda v: _is_int(v) and 0 <= v <= 599,
        "affected_agents": _agents_ok,
        "failed_agents": _agents_ok,
        "error": lambda v: isinstance(v, str) and len(v) <= MAX_ERROR_CHARS,
        "completed_at": lambda v: _is_int(v) and 0 < v <= MAX_COMPLETED_AT,
    }
    bad = {name for name, ok in checks.items() if name not in claims or not ok(claims[name])}
    if "dispatch_jti" in claims and claims["dispatch_jti"] != dispatch_jti:
        bad.add("dispatch_jti")  # optional; if present it must equal the jti suffix
    if bad:
        raise InvalidCallback([name for name in CLAIM_FIELDS if name in bad])
    return CallbackRequest(
        callback_jti=jti, dispatch_jti=dispatch_jti, run_id=claims["run_id"],
        purpose=claims["purpose"], status=claims["status"],
        wazuh_http_status=claims["wazuh_http_status"],
        affected_agents=tuple(claims["affected_agents"]),
        failed_agents=tuple(claims["failed_agents"]), error=claims["error"],
        completed_at=claims["completed_at"], rollback_token=claims["rollback_token"])


# --------------------------------------------------------------------------
# Step B
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class CallbackOutcome:
    """``recorded`` (with ``applied``) or the refusal ``reason``."""

    recorded: bool
    applied: bool = False
    reason: str | None = None
    run_id: str | None = None
    state: str | None = None

    @property
    def token_mismatch(self) -> bool:
        return self.reason == R_TOKEN_MISMATCH


def _event(event_type: str, tenant_id: Any, actor_type: str, actor_id: str, run_id: Any,
           payload: dict[str, Any]) -> Event:
    return Event(event_type=event_type, tenant_id=tenant_id, actor_type=actor_type,
                 actor_id=actor_id, subject={} if run_id is None else {"run_id": run_id},
                 payload=payload)


async def edit_card(conn: psycopg.AsyncConnection, run_id: Any, *, test_mode: bool) -> None:
    """Re-render the run's card for its new state (6.6) at priority 0, buttons per state."""
    cur = await conn.execute(_CARD_SQL, (run_id,))
    card = await cur.fetchone()
    if card is None:
        return
    text, buttons = await cards.render_async(conn, run_id, test_mode=test_mode)
    await conn.execute(_CARD_EDIT_SQL, (text, json.dumps(buttons), card[0]))


async def rollback_notice(conn: psycopg.AsyncConnection, run: Mapping[str, Any], text: str,
                          *, chat_id: int) -> None:
    """A 6.7 notice carrying the run's Roll back button (integrity-checked like a card)."""
    buttons = [{"label": cards.LABEL_ROLLBACK, "action": "r",
                "ref": cards.button_ref(run["id"])}]
    await conn.execute(_NOTICE_SQL, (run["tenant_id"], run["id"], chat_id,
                                     NOTICE_PREFIX + text, json.dumps(buttons)))


def _snapshot(run: Mapping[str, Any]) -> Mapping[str, Any]:
    action = run.get("action")
    return action if isinstance(action, Mapping) else {}


def _state_result(purpose: str, run: Mapping[str, Any], nonce: Mapping[str, Any]
                  ) -> tuple[bool, bool] | None:
    """The 5.7 state table: ``(late, applied)``, or ``None`` for ``bad_state``."""
    state = run["state"]
    if purpose == PURPOSE_ACT:
        if state == RUN_DISPATCHED:
            return False, True
        if state == RUN_CALLBACK_TIMEOUT:
            return True, True
        if state in ACT_RECORD_ONLY_STATES:
            return True, False
        return None
    if state == RUN_ROLLBACK_DISPATCHED and nonce["rollback_cycle"] == run["rollback_cycle"] \
            and nonce["attempt"] == run["rollback_attempts"]:
        return False, True
    return None  # A-30: a superseded attempt or an earlier cycle


def _effective_completed_at(req: CallbackRequest, claimed_at: dt.datetime, now: dt.datetime,
                            run_id: str) -> dt.datetime:
    """``completed_at`` clamped to ``[claimed_at − 30 s, now() + 30 s]``, else ``now()``."""
    value = dt.datetime.fromtimestamp(req.completed_at, dt.UTC)
    lower = claimed_at - dt.timedelta(seconds=COMPLETED_AT_CLAMP_S)
    upper = now + dt.timedelta(seconds=COMPLETED_AT_CLAMP_S)
    if lower <= value <= upper:
        return value
    logs.log_event(log, "completed_at_clamped", logging.WARNING, run_id=run_id,
                   completed_at=req.completed_at)
    return now


async def _apply_act(conn: psycopg.AsyncConnection, run: Mapping[str, Any],
                     req: CallbackRequest, completed: dt.datetime) -> str:
    """T7, T8 or T11; returns ``block_expires_at`` text for an applied success, else ``""``."""
    agents, failed = list(req.affected_agents), list(req.failed_agents)
    if req.status == CALLBACK_SUCCEEDED and run["agent_id"] in req.affected_agents:
        require_transition(run["state"], RUN_ACTIVE)
        duration = _snapshot(run).get("block_duration_s")
        if not isinstance(duration, int) or isinstance(duration, bool) or duration <= 0:
            raise ValueError("run snapshot has no positive block_duration_s")
        expires = completed + dt.timedelta(seconds=duration)
        await conn.execute(_ACT_ACTIVE_SQL, (completed, expires, agents, failed,
                                             req.wazuh_http_status, run["id"]))
        return format_timestamp(expires)
    require_transition(run["state"], RUN_FAILED)  # REQ-CB-003: partial failure is failed
    await conn.execute(_ACT_FAILED_SQL, (agents, failed, req.wazuh_http_status, run["id"]))
    return ""


async def _apply_rollback(conn: psycopg.AsyncConnection, run: Mapping[str, Any],
                          nonce: Mapping[str, Any], req: CallbackRequest, now: dt.datetime,
                          actor_id: str, *, chat_id: int) -> list[Event]:
    """T15, T16 or T17; returns the events that follow ``callback_received``."""
    nonce_id = uuid_text(nonce["id"])
    if req.status == CALLBACK_SUCCEEDED:
        require_transition(run["state"], RUN_ROLLED_BACK)
        await conn.execute(_ROLLED_BACK_SQL, (run["id"],))
        return [_event(EV_ROLLBACK_COMPLETED, run["tenant_id"], ACTOR_TYPE, actor_id,
                       uuid_text(run["id"]),
                       {"nonce_id": nonce_id, "rollback_cycle": int(nonce["rollback_cycle"]),
                        "attempt": int(nonce["attempt"])})]
    if run["rollback_attempts"] < ROLLBACK_MAX_ATTEMPTS:  # T16 [REQ-RB-005]
        require_transition(run["state"], RUN_ROLLBACK_PENDING)
        if nonce["attempt"] == 1:
            next_at = now
        else:
            next_at = max(now, nonce["issued_at"] + dt.timedelta(seconds=ROLLBACK_RETRY_DELAY_S))
        await conn.execute(_ROLLBACK_RETRY_SQL, (next_at, run["id"]))
        # Wake the worker's dispatcher at commit: attempt 2 goes out on re-entry (REQ-RB-005).
        await conn.execute(sql.SQL("NOTIFY {}").format(sql.Identifier(CHANNEL_DISPATCH)))
        return []
    require_transition(run["state"], RUN_ROLLBACK_FAILED)  # T17
    last_reason = "callback_failed:" + req.error[:LAST_REASON_ERROR_CHARS]
    await conn.execute(_ROLLBACK_FAILED_SQL, (last_reason, run["id"]))
    snapshot = _snapshot(run)
    await rollback_notice(conn, run, ROLLBACK_FAILED_NOTICE.format(
        srcip=snapshot.get("srcip") or run["srcip"],
        agent_id=snapshot.get("agent_id") or run["agent_id"]), chat_id=chat_id)
    return [_event(EV_ROLLBACK_FAILED, run["tenant_id"], ACTOR_TYPE, actor_id,
                   uuid_text(run["id"]),
                   {"rollback_cycle": int(run["rollback_cycle"]),
                    "attempts": int(run["rollback_attempts"]), "last_reason": last_reason})]


async def _refuse(conn: psycopg.AsyncConnection, tenant_id: Any, actor_id: str, run_id: Any,
                  nonce_id: str, purpose: str, reason: str) -> CallbackOutcome:
    await append_events_async(conn, _event(EV_CALLBACK_REFUSED, tenant_id, ACTOR_TYPE, actor_id,
                                           run_id, {"nonce_id": nonce_id, "purpose": purpose,
                                                    "reason": reason}))
    return CallbackOutcome(recorded=False, reason=reason,
                           run_id=None if run_id is None else str(run_id))


async def _record_tx(conn: psycopg.AsyncConnection, req: CallbackRequest, kid: str, *,
                     ring: KeyRing, chat_id: int, test_mode: bool) -> CallbackOutcome:
    actor_id = f"engine:{kid}"
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_NONCE_SQL, (req.dispatch_jti,))
        nonce = await cur.fetchone()
    if nonce is None:  # 1. unknown nonce (A-14)
        cur = await conn.execute(_RUN_TENANT_SQL, (req.run_id,))
        named = await cur.fetchone()
        tenant_id, subject_run = (named[0], req.run_id) if named else (TENANT_ZERO_ID, None)
        return await _refuse(conn, tenant_id, actor_id, subject_run, "", req.purpose,
                             R_UNKNOWN_NONCE)

    run = await lock_run_async(conn, nonce["run_id"])  # 2. run-row lock
    if run is None:  # nonces.run_id is a foreign key: cannot happen
        raise LookupError("nonce without its run")
    run_id = uuid_text(run["id"])
    nonce_id = uuid_text(nonce["id"])

    async def refuse(reason: str) -> CallbackOutcome:
        return await _refuse(conn, nonce["tenant_id"], actor_id, run_id, nonce_id, req.purpose,
                             reason)

    cur = await conn.execute(_RECEIPT_SQL, (req.callback_jti, nonce["id"]))
    if await cur.fetchone() is not None:  # 3.1
        return await refuse(R_DUPLICATE)
    cur = await conn.execute(_CLAIM_SQL, (nonce["id"],))
    claimed = await cur.fetchone()
    if claimed is None:  # 3.2
        return await refuse(R_UNCLAIMED)
    if req.run_id != run_id:  # 3.3
        return await refuse(R_RUN_MISMATCH)
    if req.purpose != nonce["purpose"]:  # 3.4
        return await refuse(R_PURPOSE_MISMATCH)
    if not token_matches(req.rollback_token, run, ring):  # 3.5 → 422
        return await refuse(R_TOKEN_MISMATCH)
    result = _state_result(nonce["purpose"], run, nonce)
    if result is None:  # 3.6
        return await refuse(R_BAD_STATE)
    late, applied = result

    now = await db_now_async(conn, test_mode)
    await conn.execute(_INSERT_RECEIPT_SQL, (  # 4.
        nonce["tenant_id"], req.callback_jti, nonce["id"], run["id"], nonce["purpose"],
        req.status, req.wazuh_http_status, list(req.affected_agents), list(req.failed_agents),
        req.error, req.completed_at, late, applied, now))

    block_expires_at = ""
    follow: list[Event] = []
    if applied:  # 5.
        if nonce["purpose"] == PURPOSE_ACT:
            completed = _effective_completed_at(req, claimed[0], now, run_id)
            block_expires_at = await _apply_act(conn, run, req, completed)
        else:
            follow = await _apply_rollback(conn, run, nonce, req, now, actor_id,
                                           chat_id=chat_id)
    received = _event(EV_CALLBACK_RECEIVED, run["tenant_id"], ACTOR_TYPE, actor_id, run_id, {
        "nonce_id": nonce_id, "purpose": nonce["purpose"], "status": req.status,
        "wazuh_http_status": req.wazuh_http_status,
        "affected_agents": ",".join(req.affected_agents),
        "failed_agents": ",".join(req.failed_agents), "late": 1 if late else 0,
        "block_expires_at": block_expires_at,
    })
    await append_events_async(conn, [received, *follow])  # 6.
    if applied:  # 7. card edit in the same transaction [REQ-TG-011, REQ-TG-012]
        await edit_card(conn, run["id"], test_mode=test_mode)
    cur = await conn.execute("SELECT state FROM reflex.runs WHERE id = %s", (run["id"],))
    state = (await cur.fetchone())[0]
    return CallbackOutcome(recorded=True, applied=applied, run_id=run_id, state=state)


async def record(pool: AsyncConnectionPool, req: CallbackRequest, kid: str, *, ring: KeyRing,
                 chat_id: int, test_mode: bool) -> CallbackOutcome:
    """Step B in one transaction; raises :class:`LedgerAppendError` on an append failure."""
    async with pool.connection() as conn, conn.transaction():
        outcome = await _record_tx(conn, req, kid, ring=ring, chat_id=chat_id,
                                   test_mode=test_mode)
    if outcome.recorded:
        logs.log_event(log, "callback_received", logging.INFO, run_id=outcome.run_id or "",
                       purpose=req.purpose, status=req.status, applied=outcome.applied,
                       state=outcome.state or "")
    else:
        logs.log_event(log, "callback_refused", logging.WARNING, run_id=outcome.run_id or "",
                       reason=outcome.reason or "")
    return outcome


# --------------------------------------------------------------------------
# T9: act callback timeout (scheduler tick and startup sweep) [REQ-CB-002]
# --------------------------------------------------------------------------
def _timeouts_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT r.id FROM reflex.runs r JOIN reflex.nonces n ON n.run_id = r.id"
        " AND n.purpose = 'act'"
        " JOIN reflex.nonce_claims c ON c.nonce_id = n.id AND c.outcome = 'accepted'"
        " WHERE r.state = 'dispatched'"
        " AND c.claimed_at + make_interval(secs => %s) <= {now}"
        " AND NOT EXISTS (SELECT 1 FROM reflex.callback_receipts b WHERE b.nonce_id = n.id)"
        " ORDER BY c.claimed_at, r.id LIMIT %s"
    ).format(now=now_sql(test_mode))


async def timeout_one(conn: psycopg.AsyncConnection, run_id: Any, *, chat_id: int,
                      test_mode: bool, actor_id: str = ACTOR_SCHEDULER) -> bool:
    """T9 for one run, re-checked under the run lock (the callback takes the same lock)."""
    run = await lock_run_async(conn, run_id)
    if run is None or run["state"] != RUN_DISPATCHED:
        return False
    cur = await conn.execute(_ACT_NONCE_SQL, (run["id"],))
    row = await cur.fetchone()
    if row is None:
        return False  # unclaimed: the DSP-008 sweep owns it
    nonce_id, claimed_at = row
    now = await db_now_async(conn, test_mode)
    if claimed_at + dt.timedelta(seconds=CALLBACK_TIMEOUT_S) > now:
        return False
    cur = await conn.execute(_HAS_RECEIPT_SQL, (nonce_id,))
    if await cur.fetchone() is not None:
        return False
    require_transition(run["state"], RUN_CALLBACK_TIMEOUT)
    await conn.execute(_TIMEOUT_RUN_SQL, (run["id"],))
    snapshot = _snapshot(run)
    expires = run["block_expires_at"]
    await rollback_notice(conn, run, TIMEOUT_NOTICE.format(
        agent_id=snapshot.get("agent_id") or run["agent_id"],
        srcip=snapshot.get("srcip") or run["srcip"],
        block_expires_at=format_utc(expires) if expires is not None else "unknown"),
        chat_id=chat_id)
    await edit_card(conn, run["id"], test_mode=test_mode)
    await append_events_async(conn, _event(
        EV_CALLBACK_TIMEOUT, run["tenant_id"], "system", actor_id, uuid_text(run["id"]),
        {"nonce_id": uuid_text(nonce_id), "purpose": PURPOSE_ACT,
         "started_at": format_timestamp(claimed_at)}))
    return True


@dataclass
class TimeoutOutcome:
    """Runs moved to ``callback_timeout``; append failures as ``(run_id, sqlstate)``."""

    timed_out: list[str] = field(default_factory=list)
    append_failures: list[tuple[str, str | None]] = field(default_factory=list)


async def callback_timeouts(pool: AsyncConnectionPool, *, chat_id: int, test_mode: bool,
                            limit: int = TIMEOUT_BATCH) -> TimeoutOutcome:
    """T9 for every claimed act whose callback is 180 s overdue, one transaction each."""
    outcome = TimeoutOutcome()
    async with pool.connection() as conn:
        cur = await conn.execute(_timeouts_sql(test_mode), (CALLBACK_TIMEOUT_S, limit))
        due = [str(r[0]) for r in await cur.fetchall()]
    for run_id in due:
        try:
            async with pool.connection() as conn, conn.transaction():
                done = await timeout_one(conn, run_id, chat_id=chat_id, test_mode=test_mode)
        except LedgerAppendError as exc:
            logs.log_event(log, "ledger_append_failed", logging.ERROR,
                           sqlstate=exc.sqlstate or "", context="T9", run_id=run_id)
            outcome.append_failures.append((run_id, exc.sqlstate))
            continue
        if done:
            outcome.timed_out.append(run_id)
            logs.log_event(log, "callback_timeout", logging.WARNING, run_id=run_id,
                           purpose=PURPOSE_ACT)
    return outcome

