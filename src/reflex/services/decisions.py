"""Approve and deny decisions: T2, T3 and T3r at decision (spec 4.2, 5.10.4, 6.4, 3.8)
[REQ-APR-001..006, REQ-CISO-003, REQ-CISO-004, REQ-EXP-003].

:func:`decide` is the one decision path for both channels. The operator page
(``POST /runs/{id}/approve`` and ``/deny``, 5.10.4) calls it with a
:class:`Decider` built by :func:`page_decider`; the Telegram poller of WP-17
(6.4) builds its own :class:`Decider` (``channel 'telegram'``, the approver
looked up by ``telegram_user_id``, the update ID) and passes the card-integrity
check of 6.5 as ``integrity``. Everything runs inside the caller's open
transaction, in the order of 6.4 and 5.10.4; the first failing step is the
refusal reason:

1. ``SELECT … FROM reflex.runs WHERE id = $1 FOR UPDATE`` (no run → ``None``:
   the caller answers 404 on the page, ``card_mismatch`` on Telegram);
2. the approver: an **active** ``approvers`` row of the run's tenant for this
   user (page) or Telegram user (6.4 step 2), read under the run lock, so a
   deactivation committed before the decision refuses it → ``not_approver``;
3. the channel binding of the action: on the page, the submitted
   ``action_digest`` must equal ``hex(runs.action_digest)`` for an approve
   (``action_mismatch``, REQ-CISO-003); on Telegram, the card integrity
   callback;
4. the approval row ``FOR UPDATE`` and the expiry precedence of 6.4 step 4a:
   ``expired`` when the approval is ``expired``, or ``pending`` with
   ``deadline <= now()`` (whether or not T4 has run); ``already_decided``
   when it is ``approved`` or ``denied`` (REQ-APR-003, REQ-APR-004);
5. approve only: revalidation (section 10.3, the one definition in
   :mod:`reflex.services.revalidation`); a failure is T3r: run and approval
   ``denied`` with ``decided_reason 'revalidation:<r>'`` and the decider's
   channel, the card edited, and ``decision_refused(revalidation:<r>)`` with
   actor ``system:revalidation`` (4.2 T3r, REQ-CISO-004);
6. the conditional update ``status = 'pending' AND deadline > now()`` as the
   atomic backstop; zero rows → re-read and classify with the rule of step 4;
7. accept: run ``approved`` (T2) or ``denied`` (T3); the card row's status
   line edited at priority 0 with no buttons; ``decision_accepted``; for T2
   ``NOTIFY reflex_dispatch`` (delivered at commit).

Every attempt writes one ``decisions`` row with the decider's identity, the
channel, the decision, ``decided_at``, the outcome and the run's
``action_digest`` (REQ-APR-006); every refusal also writes
``decision_refused`` (REQ-LED-005). Refusals change no run state except T3r,
so ``runs.updated_at`` (the cooldown clock) never moves on a refused attempt.
There is no function here that decides more than one run (REQ-CISO-032).
"""

from __future__ import annotations

import datetime as dt
import hmac
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final
from uuid import UUID

import psycopg
from psycopg import sql
from psycopg.rows import dict_row

from reflex.config import Settings
from reflex.constants import (
    ACTOR_REVALIDATION,
    APPROVAL_APPROVED,
    APPROVAL_DENIED,
    APPROVAL_EXPIRED,
    APPROVAL_PENDING,
    CHANNEL_DISPATCH,
    CHANNEL_REFLEX,
    CHANNEL_TELEGRAM,
    DECISION_APPROVE,
    DECISION_DENY,
    EV_DECISION_ACCEPTED,
    EV_DECISION_REFUSED,
    OUTCOME_ACCEPTED,
    OUTCOME_REFUSED,
    REVALIDATION_PREFIX,
    RUN_APPROVED,
    RUN_DENIED,
    RUN_PROPOSED,
    revalidation_reason,
)
from reflex.db.tx import lock_approval_async, lock_run_async
from reflex.domain.states import require_transition
from reflex.ledger.append import append_events_async
from reflex.ledger.canonical import format_timestamp
from reflex.ledger.events import Event
from reflex.services import revalidation
from reflex.services.clock import db_now_async
from reflex.telegram import cards

# Refusal reasons of 3.8 used here (``revalidation:<r>`` is built by the constants helper).
NOT_APPROVER: Final = "not_approver"
ALREADY_DECIDED: Final = "already_decided"
EXPIRED: Final = "expired"
ACTION_MISMATCH: Final = "action_mismatch"

DIGEST_RE: Final = re.compile(r"^[0-9a-f]{64}$")

#: 409 page texts of 5.10.4 (``revalidation:<r>`` via :func:`outcome_text`).
OUTCOME_TEXT: Final = {
    ALREADY_DECIDED: "Already decided.",
    EXPIRED: "Expired: no action taken.",
    ACTION_MISMATCH: "The action changed since this page loaded. Reload and check it.",
}

_APPROVER_BY_USER_SQL: Final = (
    "SELECT id, display_name FROM reflex.approvers"
    " WHERE tenant_id = %s AND user_id = %s AND active ORDER BY created_at, id LIMIT 1"
)
_APPROVER_BY_TELEGRAM_SQL: Final = (
    "SELECT id, display_name FROM reflex.approvers"
    " WHERE tenant_id = %s AND telegram_user_id = %s AND active ORDER BY created_at, id LIMIT 1"
)
_DECIDE_APPROVAL_SQL: Final = (
    "UPDATE reflex.approvals SET status = %s, decided_at = %s, decided_by_approver_id = %s,"
    " decided_channel = %s WHERE id = %s AND status = 'pending' AND deadline > %s"
)
_APPROVAL_REF_SQL: Final = "SELECT id FROM reflex.approvals WHERE run_id = %s"
_APPROVAL_STATUS_SQL: Final ="SELECT status, deadline FROM reflex.approvals WHERE id = %s"
_RUN_STATE_SQL: Final = "UPDATE reflex.runs SET state = %s WHERE id = %s"
_CARD_SQL: Final = (
    "SELECT id, desired_text FROM reflex.telegram_messages"
    " WHERE run_id = %s AND kind = 'card' FOR UPDATE"
)
_CARD_EDIT_SQL: Final = (
    "UPDATE reflex.telegram_messages SET desired_text = %s, desired_buttons = '[]'::jsonb,"
    " desired_version = desired_version + 1, priority = 0, next_attempt_at = now(),"
    " updated_at = now() WHERE id = %s"
)
_DECISION_SQL: Final = (
    "INSERT INTO reflex.decisions (tenant_id, approval_id, run_id, channel, decision,"
    " reflex_user_id, telegram_user_id, approver_id, presented_identifier, outcome, reason,"
    " action_digest, telegram_update_id, decided_at)"
    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id"
)

#: The Telegram card-integrity hook of 6.5 (WP-17): given the locked run, the
#: refusal reason or ``None``.
IntegrityCheck = Callable[[psycopg.AsyncConnection, Mapping[str, Any]], Awaitable[str | None]]


@dataclass(frozen=True)
class Decider:
    """Who presents a decision, on which channel, and how the ledger names them.

    The page names ``reflex_user_id``; Telegram names ``telegram_user_id``, or
    ``None`` when ``from.id`` is not a usable Telegram user ID (missing, not a
    positive 63-bit integer): such a presenter matches no approver and is
    refused ``not_approver`` with the presented value kept in
    ``presented_identifier`` (6.4, QA ADV-TG-03).
    """

    channel: str
    presented_identifier: str
    actor_type: str
    actor_id: str
    reflex_user_id: str | None = None
    telegram_user_id: int | None = None
    telegram_update_id: int | None = None

    def __post_init__(self) -> None:
        if self.channel not in (CHANNEL_REFLEX, CHANNEL_TELEGRAM):
            raise ValueError(f"not a decision channel: {self.channel!r}")
        if self.channel == CHANNEL_REFLEX and (self.reflex_user_id is None
                                               or self.telegram_user_id is not None):
            raise ValueError("a page decider names reflex_user_id only")
        if self.channel == CHANNEL_TELEGRAM and self.reflex_user_id is not None:
            raise ValueError("a Telegram decider names telegram_user_id only")


def page_decider(user_id: str) -> Decider:
    """The 5.10.4 decider: channel ``reflex``, ``presented_identifier "user:<user id>"``."""
    ident = f"user:{user_id}"
    return Decider(channel=CHANNEL_REFLEX, presented_identifier=ident, actor_type="user",
                   actor_id=ident, reflex_user_id=str(user_id))


@dataclass(frozen=True)
class DecisionResult:
    """The outcome of one :func:`decide` call (already written, not yet committed)."""

    outcome: str
    reason: str | None
    decision_id: str
    run_id: str
    run_state: str

    @property
    def accepted(self) -> bool:
        return self.outcome == OUTCOME_ACCEPTED

    @property
    def text(self) -> str:
        return outcome_text(self.reason) if self.reason is not None else ""


def outcome_text(reason: str) -> str:
    """The 5.10.4 409 sentence for a refusal reason."""
    if reason.startswith(REVALIDATION_PREFIX):
        return f"Proposal no longer valid ({reason[len(REVALIDATION_PREFIX):]})."
    return OUTCOME_TEXT.get(reason, "Not allowed.")


def classify_approval(approval: Mapping[str, Any] | None, now: dt.datetime) -> str | None:
    """Expiry precedence of 6.4 step 4a: ``expired``, ``already_decided`` or ``None``."""
    if approval is None:
        return ALREADY_DECIDED
    status = approval["status"]
    if status == APPROVAL_EXPIRED or (status == APPROVAL_PENDING and approval["deadline"] <= now):
        return EXPIRED
    if status in (APPROVAL_APPROVED, APPROVAL_DENIED):
        return ALREADY_DECIDED
    return None


def digest_matches(presented: str | None, stored: bytes) -> bool:
    """The page digest check: 64 lowercase hex equal to ``hex(runs.action_digest)``."""
    if presented is None or not DIGEST_RE.fullmatch(presented):
        return False
    return hmac.compare_digest(presented, bytes(stored).hex())


async def _approver(conn: psycopg.AsyncConnection, tenant_id: Any,
                    decider: Decider) -> dict[str, Any] | None:
    async with conn.cursor(row_factory=dict_row) as cur:
        if decider.reflex_user_id is not None:
            await cur.execute(_APPROVER_BY_USER_SQL, (tenant_id, decider.reflex_user_id))
        elif decider.telegram_user_id is None:
            return None  # an unusable from.id never matches an approver
        else:
            await cur.execute(_APPROVER_BY_TELEGRAM_SQL, (tenant_id, decider.telegram_user_id))
        return await cur.fetchone()


async def _decision_row(conn: psycopg.AsyncConnection, run: Mapping[str, Any],
                        approval: Mapping[str, Any] | None, decider: Decider,
                        approver: Mapping[str, Any] | None, decision: str, outcome: str,
                        reason: str | None, now: dt.datetime) -> str:
    cur = await conn.execute(_DECISION_SQL, (
        run["tenant_id"], None if approval is None else approval["id"], run["id"],
        decider.channel, decision, decider.reflex_user_id, decider.telegram_user_id,
        None if approver is None else approver["id"], decider.presented_identifier,
        outcome, reason, run["action_digest"], decider.telegram_update_id, now))
    row = await cur.fetchone()
    assert row is not None
    return str(row[0])


def _subject(run: Mapping[str, Any], approval: Mapping[str, Any] | None) -> dict[str, Any]:
    subject: dict[str, Any] = {"run_id": str(run["id"])}
    if approval is not None:
        subject["approval_id"] = str(approval["id"])
    return subject


async def _refuse(conn: psycopg.AsyncConnection, run: Mapping[str, Any],
                  approval: Mapping[str, Any] | None, decider: Decider,
                  approver: Mapping[str, Any] | None, decision: str, reason: str,
                  now: dt.datetime, *, system_actor: bool = False) -> DecisionResult:
    """The ``decisions`` row and ``decision_refused`` of one refused attempt."""
    decision_id = await _decision_row(conn, run, approval, decider, approver, decision,
                                      OUTCOME_REFUSED, reason, now)
    await append_events_async(conn, Event(
        event_type=EV_DECISION_REFUSED, tenant_id=run["tenant_id"],
        actor_type="system" if system_actor else decider.actor_type,
        actor_id=ACTOR_REVALIDATION if system_actor else decider.actor_id,
        subject=_subject(run, approval),
        payload={"decision_id": decision_id, "decision": decision, "reason": reason,
                 "channel": decider.channel,
                 "presented_identifier": decider.presented_identifier},
    ))
    state = RUN_DENIED if system_actor else run["state"]
    return DecisionResult(OUTCOME_REFUSED, reason, decision_id, str(run["id"]), state)


async def _edit_card(conn: psycopg.AsyncConnection, run_id: Any, status: str) -> None:
    cur = await conn.execute(_CARD_SQL, (run_id,))
    card = await cur.fetchone()
    if card is not None:
        await conn.execute(_CARD_EDIT_SQL, (cards.with_status(card[1], status), card[0]))


async def decide(conn: psycopg.AsyncConnection, run_id: UUID | str, decision: str,
                 decider: Decider, settings: Settings, *, test_mode: bool,
                 action_digest: str | None = None,
                 integrity: IntegrityCheck | None = None) -> DecisionResult | None:
    """One approve or deny attempt inside the caller's transaction; ``None`` if no run.

    ``action_digest`` is the page's submitted digest and is required for a
    page approve; ``integrity`` is the Telegram card check (6.5).
    """
    if decision not in (DECISION_APPROVE, DECISION_DENY):
        raise ValueError(f"not an approve or deny decision: {decision!r}")
    run = await lock_run_async(conn, run_id)
    if run is None:
        return None
    now = await db_now_async(conn, test_mode)
    approver = await _approver(conn, run["tenant_id"], decider)
    if approver is None:
        approval = await _approval_ref(conn, run["id"])
        return await _refuse(conn, run, approval, decider, None, decision, NOT_APPROVER, now)

    if decider.channel == CHANNEL_REFLEX and decision == DECISION_APPROVE \
            and not digest_matches(action_digest, run["action_digest"]):
        approval = await _approval_ref(conn, run["id"])
        return await _refuse(conn, run, approval, decider, approver, decision,
                             ACTION_MISMATCH, now)
    if integrity is not None:
        reason = await integrity(conn, run)
        if reason is not None:
            approval = await _approval_ref(conn, run["id"])
            return await _refuse(conn, run, approval, decider, approver, decision, reason, now)

    approval = await lock_approval_async(conn, run["id"])
    reason = classify_approval(approval, now)
    if reason is None and run["state"] != RUN_PROPOSED:
        reason = ALREADY_DECIDED  # unreachable while runs_guard and T1 hold; fail closed
    if reason is not None:
        return await _refuse(conn, run, approval, decider, approver, decision, reason, now)
    assert approval is not None

    if decision == DECISION_APPROVE:
        failing = await revalidation.check_async(conn, run, settings)
        if failing is not None:
            await revalidation.apply_t3r_async(conn, run, approval, failing, now=now,
                                               channel=decider.channel)
            return await _refuse(conn, run, approval, decider, approver, decision,
                                 revalidation_reason(failing), now, system_actor=True)

    status, target = ((APPROVAL_APPROVED, RUN_APPROVED) if decision == DECISION_APPROVE
                      else (APPROVAL_DENIED, RUN_DENIED))
    cur = await conn.execute(_DECIDE_APPROVAL_SQL, (status, now, approver["id"],
                                                    decider.channel, approval["id"], now))
    if cur.rowcount != 1:
        cur = await conn.execute(_APPROVAL_STATUS_SQL, (approval["id"],))
        row = await cur.fetchone()
        current = None if row is None else {"status": row[0], "deadline": row[1]}
        reason = classify_approval(current, now) or ALREADY_DECIDED
        return await _refuse(conn, run, approval, decider, approver, decision, reason, now)

    require_transition(run["state"], target)
    await conn.execute(_RUN_STATE_SQL, (target, run["id"]))
    status_text = (cards.approved_status(approver["display_name"], now)
                   if decision == DECISION_APPROVE
                   else cards.denied_status(approver["display_name"], now))
    await _edit_card(conn, run["id"], status_text)
    decision_id = await _decision_row(conn, run, approval, decider, approver, decision,
                                      OUTCOME_ACCEPTED, None, now)
    await append_events_async(conn, Event(
        event_type=EV_DECISION_ACCEPTED, tenant_id=run["tenant_id"],
        actor_type=decider.actor_type, actor_id=decider.actor_id,
        subject={"run_id": str(run["id"]), "approval_id": str(approval["id"])},
        payload={
            "decision_id": decision_id,
            "decision": status,
            "channel": decider.channel,
            "approver_id": str(approver["id"]),
            "telegram_user_id": ("" if decider.telegram_user_id is None
                                 else str(decider.telegram_user_id)),
            "reflex_user_id": decider.reflex_user_id or "",
            "action_digest": bytes(run["action_digest"]).hex(),
            "decided_at": format_timestamp(now),
        },
    ))
    if decision == DECISION_APPROVE:
        await conn.execute(sql.SQL("NOTIFY {}").format(sql.Identifier(CHANNEL_DISPATCH)))
    return DecisionResult(OUTCOME_ACCEPTED, None, decision_id, str(run["id"]), target)


async def _approval_ref(conn: psycopg.AsyncConnection, run_id: Any) -> dict[str, Any] | None:
    """The approval's ID for a refusal's subject (no lock: the run lock serialises it)."""
    cur = await conn.execute(_APPROVAL_REF_SQL, (run_id,))
    row = await cur.fetchone()
    return None if row is None else {"id": row[0]}
