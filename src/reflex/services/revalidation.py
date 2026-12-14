"""Revalidation and T3r (spec 10.3, 4.2, 3.8, 4.5) [REQ-CISO-004, REQ-CISO-007, REQ-LED-005].

**The one definition.** :func:`check_async` reruns REQ-PB-003 checks 1 to 5
(kill switch, rule eligibility, global address, allowlists including
``critical_infra``, target agent) and P1 enablement against current
configuration and the run's action snapshot, and returns the first failing
reason. It uses :func:`reflex.services.proposal.guard_checks_async`, the same
code as T1. The address is the snapshot ``srcip``; the agent check compares the
snapshot ``agent_id`` and ``agent_name`` with the current pin (A-39), so a pin
change after the proposal denies it. The rule is the trigger alert's
``rule_id``. P1 disabled for the tenant reports ``target_not_enabled`` (no
target is enabled while the playbook is off; the 3.8 catalogue allows only the
check 1 to 5 reasons after ``revalidation:``). A snapshot without the five
REQ-CISO-003 keys also reports ``target_not_enabled``.

Callers: the approve paths of WP-13 (6.4 step 4b, 5.10.4), the act claim of
WP-15 (5.6 act 11) and the scheduler tick here.

**T3r.** :func:`apply_t3r_async` writes the state part of a revalidation
denial inside the caller's transaction (run row and approval row already
locked): approval ``denied`` with ``decided_reason = 'revalidation:<r>'`` and
the caller's ``decided_channel`` (``decided_by_approver_id`` stays NULL, which
card-integrity rule 3b of 6.5 reads, A-47); run ``denied`` with the same
``state_reason``; the card edited to "Denied: proposal no longer valid (<r>).
No action taken." at priority 0 with no buttons. :func:`revalidate_one` is the
tick's system variant: it adds the ``decisions`` row (``channel 'system'``,
``decision 'none'``, ``presented_identifier 'system:revalidation'``, outcome
``refused``) and the ledger ``decision_refused(revalidation:<r>)`` with actor
``system:revalidation``.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final
from uuid import UUID

import psycopg
from psycopg import sql
from psycopg_pool import AsyncConnectionPool

from reflex import logs
from reflex.config import Settings
from reflex.constants import (
    ACTOR_REVALIDATION,
    APPROVAL_PENDING,
    CHANNEL_SYSTEM,
    DECISION_NONE,
    EV_DECISION_REFUSED,
    OUTCOME_REFUSED,
    RUN_PROPOSED,
    SKIP_DISPATCH_DISABLED,
    SKIP_TARGET_NOT_ENABLED,
    SYSTEM_PRESENTED_IDENTIFIER,
    revalidation_reason,
)
from reflex.db.tx import lock_approval_async, lock_run_async
from reflex.domain import action as action_mod
from reflex.domain.ip import canonical
from reflex.ledger.append import LedgerAppendError, append_events_async
from reflex.ledger.events import Event
from reflex.services.clock import db_now_async, now_sql
from reflex.services.proposal import (
    Target,
    guard_checks_async,
    load_playbook_async,
    load_switches_async,
)
from reflex.telegram import cards

log = logging.getLogger("reflex.revalidation")

REVALIDATION_BATCH: Final = 200  # pending proposals examined per tick
_RULE_SQL: Final = "SELECT rule_id FROM reflex.alerts WHERE id = %s"
_DENY_APPROVAL_SQL: Final = (
    "UPDATE reflex.approvals SET status = 'denied', decided_at = %s, decided_reason = %s,"
    " decided_channel = %s WHERE id = %s"
)
_DENY_RUN_SQL: Final = (
    "UPDATE reflex.runs SET state = 'denied', state_reason = %s WHERE id = %s"
)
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
    " presented_identifier, outcome, reason, action_digest, decided_at)"
    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id"
)


def denied_status(reason: str) -> str:
    """The 6.6 status line of a revalidation denial; ``reason`` is the bare check reason."""
    return f"Denied: proposal no longer valid ({reason}). No action taken."


async def check_async(conn: psycopg.AsyncConnection, run: Mapping[str, Any],
                      settings: Settings) -> str | None:
    """Checks 1-5 and P1 enablement for a run's snapshot; the bare reason, or ``None``."""
    tenant_id = str(run["tenant_id"])
    playbook = await load_playbook_async(conn, tenant_id)
    switches = await load_switches_async(conn)
    snapshot = run.get("action")
    if playbook is None or not action_mod.is_complete(snapshot):
        return SKIP_TARGET_NOT_ENABLED if switches.kill_switch_off else SKIP_DISPATCH_DISABLED
    cur = await conn.execute(_RULE_SQL, (run["trigger_alert_id"],))
    row = await cur.fetchone()
    target = Target(rule_id=row[0] if row else "", address=canonical(snapshot["srcip"]),
                    agent_id=snapshot["agent_id"], agent_name=snapshot["agent_name"])
    reason = await guard_checks_async(conn, tenant_id, target, playbook, switches, settings)
    if reason is not None:
        return reason
    if not playbook.enabled:
        return SKIP_TARGET_NOT_ENABLED
    return None


async def apply_t3r_async(conn: psycopg.AsyncConnection, run: Mapping[str, Any],
                          approval: Mapping[str, Any], reason: str, *, now: Any,
                          channel: str) -> None:
    """The state part of T3r in the caller's transaction (run and approval locked)."""
    full = revalidation_reason(reason)
    await conn.execute(_DENY_APPROVAL_SQL, (now, full, channel, approval["id"]))
    await conn.execute(_DENY_RUN_SQL, (full, run["id"]))
    cur = await conn.execute(_CARD_SQL, (run["id"],))
    card = await cur.fetchone()
    if card is not None:
        await conn.execute(_CARD_EDIT_SQL, (cards.with_status(card[1], denied_status(reason)),
                                            card[0]))


def _pending_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT r.id FROM reflex.runs r JOIN reflex.approvals a ON a.run_id = r.id"
        " WHERE r.state = 'proposed' AND a.status = 'pending' AND a.deadline > {now}"
        " ORDER BY a.created_at, r.id LIMIT %s"
    ).format(now=now_sql(test_mode))


async def revalidate_one(conn: psycopg.AsyncConnection, run_id: UUID | str,
                         settings: Settings, *, test_mode: bool) -> str | None:
    """Tick T3r for one pending proposal (system variant); the reason when it was denied."""
    run = await lock_run_async(conn, run_id)
    if run is None or run["state"] != RUN_PROPOSED:
        return None
    approval = await lock_approval_async(conn, run_id)
    if approval is None or approval["status"] != APPROVAL_PENDING:
        return None
    now = await db_now_async(conn, test_mode)
    if approval["deadline"] <= now:
        return None  # T4 owns it
    reason = await check_async(conn, run, settings)
    if reason is None:
        return None
    full = revalidation_reason(reason)
    await apply_t3r_async(conn, run, approval, reason, now=now, channel=CHANNEL_SYSTEM)
    cur = await conn.execute(_DECISION_SQL, (
        run["tenant_id"], approval["id"], run["id"], CHANNEL_SYSTEM, DECISION_NONE,
        SYSTEM_PRESENTED_IDENTIFIER, OUTCOME_REFUSED, full, run["action_digest"], now))
    decision_id = (await cur.fetchone())[0]
    await append_events_async(conn, Event(
        event_type=EV_DECISION_REFUSED, tenant_id=run["tenant_id"], actor_type="system",
        actor_id=ACTOR_REVALIDATION,
        subject={"run_id": run["id"], "approval_id": approval["id"]},
        payload={"decision_id": decision_id, "decision": DECISION_NONE, "reason": full,
                 "channel": CHANNEL_SYSTEM, "presented_identifier": SYSTEM_PRESENTED_IDENTIFIER},
    ))
    return reason


@dataclass
class RevalidationOutcome:
    """One tick pass: denied ``(run_id, reason)`` pairs and append failures."""

    denied: list[tuple[str, str]] = field(default_factory=list)
    append_failures: list[tuple[str, str | None]] = field(default_factory=list)


async def revalidate_pending(pool: AsyncConnectionPool, settings: Settings, *, test_mode: bool,
                             limit: int = REVALIDATION_BATCH) -> RevalidationOutcome:
    """Revalidate every pending proposal, one transaction each (4.5 tick)."""
    outcome = RevalidationOutcome()
    async with pool.connection() as conn:
        cur = await conn.execute(_pending_sql(test_mode), (limit,))
        run_ids = [str(row[0]) for row in await cur.fetchall()]
    for run_id in run_ids:
        try:
            async with pool.connection() as conn, conn.transaction():
                reason = await revalidate_one(conn, run_id, settings, test_mode=test_mode)
        except LedgerAppendError as exc:
            logs.log_event(log, "ledger_append_failed", logging.ERROR,
                           sqlstate=exc.sqlstate or "", context="T3r", run_id=run_id)
            outcome.append_failures.append((run_id, exc.sqlstate))
            continue
        if reason is not None:
            outcome.denied.append((run_id, reason))
            logs.log_event(log, "proposal_revalidation_denied", logging.WARNING,
                           run_id=run_id, reason=reason)
    return outcome
