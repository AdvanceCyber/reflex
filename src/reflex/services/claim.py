"""``POST /api/engine/claim``: the one-time nonce claim (spec 5.6, 5.5.3, 4.2, 4.3)
[REQ-DSP-007, REQ-DSP-004, REQ-DSP-005, REQ-DSP-008, REQ-RB-004, REQ-CISO-004,
REQ-CISO-005, REQ-CB-002].

The route verifies the token with :func:`reflex.crypto.jwt_profile.verify_engine_token`
(audience ``reflex-engine-claim``) and hands the verified claims here.

**Step A** (:func:`parse_claims`): the custom claims must have the 5.5.3 types
(``run_id`` a lowercase UUID, ``purpose`` ``act`` or ``rollback``, ``dispatch_jti``
``^[A-Za-z0-9_-]{22,64}$``, ``rollback_token`` ``^[0-9a-f]{64}$``); a mismatch is
403 because the endpoint has no 422 (A-13).

**Step B** (:func:`claim`, one transaction):

1. the nonce by ``jti = dispatch_jti``; none → ``nonce_claim_refused(unknown_nonce)``
   with ``nonce_id ""``, attributed to the run the token names if it exists,
   else tenant zero with no subject (A-14), commit, 409;
2. the run row ``FOR UPDATE`` (orders this against the REQ-DSP-004 exhaustion
   path, the REQ-DSP-008 sweep and the callback);
3. a ``nonce_claims`` row for this nonce, ``dispatch_jti`` or ``claim_jti`` →
   ``duplicate``, 409;
4. the re-checks of the 5.6 table in order, in database time; the first failure
   is the reason (act: run, purpose, expiry, rollback token, ``dispatched``,
   approved, decided before the deadline, decision at most 300 s old, approver
   active, kill switch off, revalidation; rollback: run, purpose, expiry, rollback
   token, ``rollback_dispatched`` with the nonce of the current cycle and attempt);
5. exactly one ``nonce_claims`` row with its final outcome: ``accepted`` (its
   ``claimed_at`` starts the 180 s callback timer) and ``nonce_claimed``, or
   ``refused`` with the reason and ``nonce_claim_refused``. A refused first claim
   consumes the nonce, so a replay is ``duplicate``. A ``unique_violation`` on the
   insert (unreachable under the run lock) rolls back and retries once, which then
   answers ``duplicate``;
6. commit; 200 ``{"status":"claimed"}`` or 409 ``{"error":"claim_refused"}``. The
   409 body never names the reason: it is in the ledger and in the log line
   ``claim_refused``.

Rollback claims skip the kill switch and revalidation: removing a block is always
allowed `[REQ-DSP-005]`. Ledger rows carry actor ``machine`` / ``engine:<kid>``.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from reflex import logs
from reflex.config import Settings
from reflex.constants import (
    APPROVAL_APPROVED,
    CLAIM_FRESHNESS_S,
    EV_NONCE_CLAIM_REFUSED,
    EV_NONCE_CLAIMED,
    NONCE_PURPOSES,
    PURPOSE_ACT,
    PURPOSE_ROLLBACK,
    REVALIDATION_PREFIX,
    RUN_DISPATCHED,
    RUN_ROLLBACK_DISPATCHED,
    SKIP_DISPATCH_DISABLED,
    TENANT_ZERO_ID,
)
from reflex.crypto import rollback_token
from reflex.crypto.jwt_profile import DISPATCH_JTI_RE
from reflex.crypto.keyring import KeyRing
from reflex.db.tx import lock_run_async
from reflex.ledger.append import LedgerAppendError, append_events_async
from reflex.ledger.canonical import format_timestamp, uuid_text
from reflex.ledger.events import Event
from reflex.services import revalidation
from reflex.services.clock import db_now_async
from reflex.services.proposal import load_switches_async

log = logging.getLogger("reflex.claim")

ACTOR_TYPE: Final = "machine"
UUID_RE: Final = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# Refusal reasons (3.8, 5.6).
R_UNKNOWN_NONCE: Final = "unknown_nonce"
R_DUPLICATE: Final = "duplicate"
R_RUN_MISMATCH: Final = "run_mismatch"
R_PURPOSE_MISMATCH: Final = "purpose_mismatch"
R_NONCE_EXPIRED: Final = "nonce_expired"
R_TOKEN_MISMATCH: Final = "rollback_token_mismatch"
R_BAD_STATE: Final = "bad_state"
R_NOT_APPROVED: Final = "not_approved"
R_AFTER_DEADLINE: Final = "decided_after_deadline"
R_STALE: Final = "stale_approval"
R_APPROVER_INACTIVE: Final = "approver_inactive"
R_DISPATCH_DISABLED: Final = "dispatch_disabled"

OUTCOME_ACCEPTED: Final = "accepted"
OUTCOME_REFUSED: Final = "refused"

_NONCE_SQL: Final = (
    "SELECT id, tenant_id, run_id, purpose, rollback_cycle, attempt, expires_at"
    " FROM reflex.nonces WHERE jti = %s"
)
_RUN_TENANT_SQL: Final = "SELECT tenant_id FROM reflex.runs WHERE id = %s"
_DUPLICATE_SQL: Final = (
    "SELECT 1 FROM reflex.nonce_claims WHERE nonce_id = %s OR dispatch_jti = %s"
    " OR claim_jti = %s"
)
_APPROVAL_SQL: Final = (
    "SELECT a.status, a.decided_at, a.deadline, a.decided_by_approver_id, ap.active"
    " FROM reflex.approvals a LEFT JOIN reflex.approvers ap ON ap.id = a.decided_by_approver_id"
    " WHERE a.run_id = %s"
)
_INSERT_SQL: Final = (
    "INSERT INTO reflex.nonce_claims (tenant_id, nonce_id, dispatch_jti, claim_jti, run_id,"
    " purpose, outcome, refusal_reason, claimed_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)"
)


@dataclass(frozen=True)
class ClaimRequest:
    """The verified custom claims of a claim token (5.5.3)."""

    run_id: str
    purpose: str
    dispatch_jti: str
    claim_jti: str
    rollback_token: str = ""

    def __repr__(self) -> str:  # never print the rollback token
        return (f"ClaimRequest(run_id={self.run_id!r}, purpose={self.purpose!r},"
                f" dispatch_jti=<{len(self.dispatch_jti)} chars>)")


@dataclass(frozen=True)
class ClaimOutcome:
    """What the transaction decided: accepted, or the refusal reason."""

    accepted: bool
    reason: str | None
    run_id: str | None


class InvalidClaim(ValueError):
    """A verified claim token whose custom claims are malformed (403, A-13)."""

    def __init__(self, fields: list[str]) -> None:
        super().__init__(",".join(fields))
        self.fields = fields


def parse_claims(claims: Mapping[str, Any]) -> ClaimRequest:
    """Step A: the 5.5.3 custom claim types; :class:`InvalidClaim` names the bad claims."""
    bad: list[str] = []
    run_id = claims.get("run_id")
    if not isinstance(run_id, str) or not UUID_RE.fullmatch(run_id):
        bad.append("run_id")
    purpose = claims.get("purpose")
    if purpose not in NONCE_PURPOSES:
        bad.append("purpose")
    dispatch_jti = claims.get("dispatch_jti")
    if not isinstance(dispatch_jti, str) or not DISPATCH_JTI_RE.fullmatch(dispatch_jti):
        bad.append("dispatch_jti")
    token = claims.get("rollback_token")
    if not isinstance(token, str) or not rollback_token.TOKEN_RE.fullmatch(token):
        bad.append("rollback_token")
    if bad:
        raise InvalidClaim(bad)
    return ClaimRequest(run_id=run_id, purpose=purpose, dispatch_jti=dispatch_jti,
                        claim_jti=str(claims["jti"]), rollback_token=token)


class _RetryClaim(Exception):
    """The ``nonce_claims`` insert hit a unique violation: retry once as step 3."""


def _event(event_type: str, tenant_id: Any, kid: str, run_id: Any,
           payload: dict[str, Any]) -> Event:
    return Event(event_type=event_type, tenant_id=tenant_id, actor_type=ACTOR_TYPE,
                 actor_id=f"engine:{kid}",
                 subject={} if run_id is None else {"run_id": run_id}, payload=payload)


def _snapshot(run: Mapping[str, Any]) -> Mapping[str, Any]:
    action = run.get("action")
    return action if isinstance(action, Mapping) else {}


def token_matches(presented: str, run: Mapping[str, Any], ring: KeyRing) -> bool:
    """5.5.4 for the run: the recorded kid, the snapshot's address and agent."""
    snapshot = _snapshot(run)
    srcip, agent_id = snapshot.get("srcip"), snapshot.get("agent_id")
    if not isinstance(srcip, str) or not isinstance(agent_id, str):
        return False
    return rollback_token.matches(presented, ring, run.get("rollback_key_id"),
                                  uuid_text(run["id"]), srcip, agent_id)


async def _act_checks(conn: psycopg.AsyncConnection, run: Mapping[str, Any], now: Any,
                      settings: Settings) -> str | None:
    """Act checks 5 to 11 (5.6); the first failing reason."""
    if run["state"] != RUN_DISPATCHED:
        return R_BAD_STATE
    cur = await conn.execute(_APPROVAL_SQL, (run["id"],))
    approval = await cur.fetchone()
    if approval is None:
        return R_NOT_APPROVED
    status, decided_at, deadline, approver_id, approver_active = approval
    if status != APPROVAL_APPROVED or decided_at is None:
        return R_NOT_APPROVED
    if not decided_at < deadline:
        return R_AFTER_DEADLINE
    if (now - decided_at).total_seconds() > CLAIM_FRESHNESS_S:  # REQ-CISO-005
        return R_STALE
    if approver_id is None or approver_active is not True:
        return R_APPROVER_INACTIVE
    switches = await load_switches_async(conn)
    if not switches.kill_switch_off:  # REQ-DSP-005, REQ-OPS-010, REQ-CISO-007
        return R_DISPATCH_DISABLED
    reason = await revalidation.check_async(conn, run, settings)  # REQ-CISO-004
    if reason == SKIP_DISPATCH_DISABLED:
        return R_DISPATCH_DISABLED
    if reason is not None:
        return REVALIDATION_PREFIX + reason
    return None


def _rollback_check(run: Mapping[str, Any], nonce: Mapping[str, Any]) -> str | None:
    """Rollback check 5 (5.6) [REQ-RB-005]: the current attempt of the current cycle."""
    if run["state"] != RUN_ROLLBACK_DISPATCHED \
            or nonce["rollback_cycle"] != run["rollback_cycle"] \
            or nonce["attempt"] != run["rollback_attempts"]:
        return R_BAD_STATE
    return None


class RefusalNotRecorded(LedgerAppendError):
    """A claim that is refused could not be recorded because the ledger append failed
    (12.5.1). The transaction rolls back (the nonce stays unclaimed), and the route still
    answers 409 ``claim_refused``: the refusal itself never depended on the ledger, and an
    act claim must fail closed while appends fail (12.5.1 step 2, 13.3 ``at051-append``)."""

    def __init__(self, exc: LedgerAppendError, reason: str, run_id: str | None) -> None:
        super().__init__(str(exc), exc.sqlstate)
        self.reason = reason
        self.run_id = run_id


async def _refuse(conn: psycopg.AsyncConnection, event: Any, reason: str,
                  run_id: str | None) -> ClaimOutcome:
    """Append ``nonce_claim_refused``; on a ledger failure raise :class:`RefusalNotRecorded`."""
    try:
        await append_events_async(conn, event)
    except LedgerAppendError as exc:
        raise RefusalNotRecorded(exc, reason, run_id) from exc
    return ClaimOutcome(False, reason, run_id)


async def _claim_tx(conn: psycopg.AsyncConnection, req: ClaimRequest, kid: str, *,
                    ring: KeyRing, settings: Settings) -> ClaimOutcome:
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_NONCE_SQL, (req.dispatch_jti,))
        nonce = await cur.fetchone()
    if nonce is None:  # 1. unknown nonce (A-14)
        cur = await conn.execute(_RUN_TENANT_SQL, (req.run_id,))
        named = await cur.fetchone()
        tenant_id, subject_run = (named[0], req.run_id) if named else (TENANT_ZERO_ID, None)
        return await _refuse(conn, _event(
            EV_NONCE_CLAIM_REFUSED, tenant_id, kid, subject_run,
            {"nonce_id": "", "purpose": req.purpose, "reason": R_UNKNOWN_NONCE}),
            R_UNKNOWN_NONCE, subject_run)

    run = await lock_run_async(conn, nonce["run_id"])  # 2. run-row lock
    if run is None:  # nonces.run_id is a foreign key: cannot happen
        raise LookupError("nonce without its run")
    run_id = uuid_text(run["id"])
    nonce_id = uuid_text(nonce["id"])
    cur = await conn.execute(_DUPLICATE_SQL, (nonce["id"], req.dispatch_jti, req.claim_jti))
    if await cur.fetchone() is not None:  # 3. duplicate
        return await _refuse(conn, _event(
            EV_NONCE_CLAIM_REFUSED, nonce["tenant_id"], kid, run_id,
            {"nonce_id": nonce_id, "purpose": req.purpose, "reason": R_DUPLICATE}),
            R_DUPLICATE, run_id)

    now = await db_now_async(conn, settings.test_mode)
    reason: str | None = None  # 4. re-checks
    if req.run_id != run_id:
        reason = R_RUN_MISMATCH
    elif req.purpose != nonce["purpose"]:
        reason = R_PURPOSE_MISMATCH
    elif not now < nonce["expires_at"]:
        reason = R_NONCE_EXPIRED
    elif not token_matches(req.rollback_token, run, ring):  # both purposes (A-12)
        reason = R_TOKEN_MISMATCH
    elif nonce["purpose"] == PURPOSE_ACT:
        reason = await _act_checks(conn, run, now, settings)
    elif nonce["purpose"] == PURPOSE_ROLLBACK:
        reason = _rollback_check(run, nonce)

    outcome = OUTCOME_ACCEPTED if reason is None else OUTCOME_REFUSED
    try:  # 5. exactly one claim row with its final outcome
        async with conn.transaction():  # savepoint, so a unique violation is recoverable
            await conn.execute(_INSERT_SQL, (nonce["tenant_id"], nonce["id"], req.dispatch_jti,
                                             req.claim_jti, run["id"], nonce["purpose"],
                                             outcome, reason, now))
    except psycopg.errors.UniqueViolation:
        raise _RetryClaim from None
    if reason is None:
        await append_events_async(conn, _event(
            EV_NONCE_CLAIMED, nonce["tenant_id"], kid, run_id,
            {"nonce_id": nonce_id, "purpose": nonce["purpose"],
             "claimed_at": format_timestamp(now)}))
        return ClaimOutcome(True, None, run_id)
    return await _refuse(conn, _event(
        EV_NONCE_CLAIM_REFUSED, nonce["tenant_id"], kid, run_id,
        {"nonce_id": nonce_id, "purpose": req.purpose, "reason": reason}), reason, run_id)


async def claim(pool: AsyncConnectionPool, req: ClaimRequest, kid: str, *, ring: KeyRing,
                settings: Settings) -> ClaimOutcome:
    """Step B in one transaction (retried once after a unique violation, 5.6 step 5)."""
    for attempt in (1, 2):
        try:
            async with pool.connection() as conn, conn.transaction():
                outcome = await _claim_tx(conn, req, kid, ring=ring, settings=settings)
        except _RetryClaim:
            if attempt == 2:
                raise RuntimeError("nonce claim insert conflicted twice") from None
            continue
        if outcome.accepted:
            logs.log_event(log, "nonce_claimed", logging.INFO, run_id=outcome.run_id or "",
                           purpose=req.purpose)
        else:
            logs.log_event(log, "claim_refused", logging.WARNING, run_id=outcome.run_id or "",
                           reason=outcome.reason or "")
        return outcome
    raise AssertionError("unreachable")
