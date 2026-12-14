"""Approval expiry, T4 (spec 4.2, 4.3, 4.5) [REQ-EXP-001, REQ-EXP-003, REQ-EXP-004].

The scheduler tick (every 5 s) and the startup sweep call
:func:`expire_due_approvals`. It selects the pending approvals whose
``deadline <= now()`` (database time; the frozen ``reflex.test_now`` GUC in
test builds) and expires each in its own transaction, in the spec 4.2 order:

1. ``SELECT … FROM reflex.runs WHERE id = $1 FOR UPDATE``; the run must still
   be ``proposed``;
2. the approval row ``FOR UPDATE``; it must still be ``pending`` with
   ``deadline <= now()``;
3. approval ``status = 'expired'`` (``decided_at = now()``, required by the
   ``approvals`` CHECK), run ``state = 'expired'``;
4. the card row, if one exists: status line ``Expired: no action taken.``,
   no ``Deadline`` line, no buttons, ``desired_version + 1``, priority 0, so
   the outbox sends the edit before any card or notice `[REQ-EXP-002]`;
5. ledger ``approval_expired {deadline, action "none"}`` (lock last), commit.

Re-checking state under the row locks makes concurrent ticks safe: two
workers racing the same deadline write one expiry and one ledger entry
(QA K-06). A ledger append failure rolls the run's transaction back and is
reported to the caller, which runs the 12.5.1 path; the expiry stays due and
is retried by the next tick. The timers of later states (T9, T10, T12, T16)
join the tick with their work packages.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Final
from uuid import UUID

import psycopg
from psycopg import sql
from psycopg_pool import AsyncConnectionPool

from reflex import logs
from reflex.constants import (
    ACTOR_SCHEDULER,
    APPROVAL_PENDING,
    EV_APPROVAL_EXPIRED,
    RUN_PROPOSED,
)
from reflex.db.tx import lock_approval_async, lock_run_async
from reflex.ledger.append import LedgerAppendError, append_events_async
from reflex.ledger.canonical import format_timestamp
from reflex.ledger.events import Event
from reflex.services.clock import db_now_async, now_sql

log = logging.getLogger("reflex.expiry")

EXPIRY_BATCH: Final = 100  # approvals examined per tick; the rest are due at the next tick
EXPIRED_STATUS_LINE: Final = "Status: Expired: no action taken."
_STATUS_LINE_RE: Final = re.compile(r"^Status: .*$", re.MULTILINE)
_DEADLINE_LINE_RE: Final = re.compile(r"^Deadline: .*(\n|$)", re.MULTILINE)


def _due_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT run_id FROM reflex.approvals WHERE status = 'pending' AND deadline <= {now}"
        " ORDER BY deadline, run_id LIMIT %s"
    ).format(now=now_sql(test_mode))


_EXPIRE_APPROVAL_SQL: Final = (
    "UPDATE reflex.approvals SET status = 'expired', decided_at = %s WHERE id = %s"
)
_EXPIRE_RUN_SQL: Final = "UPDATE reflex.runs SET state = 'expired' WHERE id = %s"
_CARD_SQL: Final = (
    "SELECT id, desired_text FROM reflex.telegram_messages"
    " WHERE run_id = %s AND kind = 'card' FOR UPDATE"
)
_CARD_EDIT_SQL: Final = (
    "UPDATE reflex.telegram_messages SET desired_text = %s, desired_buttons = '[]'::jsonb,"
    " desired_version = desired_version + 1, priority = 0, next_attempt_at = now(),"
    " updated_at = now() WHERE id = %s"
)


@dataclass
class ExpiryOutcome:
    """What one pass did: the expired run IDs, and append failures as ``(run_id, sqlstate)``."""

    expired: list[str] = field(default_factory=list)
    append_failures: list[tuple[str, str | None]] = field(default_factory=list)


def expired_card_text(text: str) -> str:
    """The card text with the expired status line and without the ``Deadline`` line (6.6)."""
    edited = _DEADLINE_LINE_RE.sub("", text)
    if _STATUS_LINE_RE.search(edited):
        edited = _STATUS_LINE_RE.sub(EXPIRED_STATUS_LINE, edited, count=1)
    return edited.rstrip("\n") or EXPIRED_STATUS_LINE


async def due_run_ids(
    conn: psycopg.AsyncConnection, *, test_mode: bool, limit: int = EXPIRY_BATCH
) -> list[str]:
    """Run IDs of pending approvals at or past their deadline, oldest deadline first."""
    cur = await conn.execute(_due_sql(test_mode), (limit,))
    return [str(row[0]) for row in await cur.fetchall()]


async def expire_one(
    conn: psycopg.AsyncConnection, run_id: UUID | str, *, test_mode: bool,
    actor_id: str = ACTOR_SCHEDULER,
) -> bool:
    """T4 for one run inside the caller's open transaction; ``False`` if no longer due."""
    run = await lock_run_async(conn, run_id)
    if run is None or run["state"] != RUN_PROPOSED:
        return False
    approval = await lock_approval_async(conn, run_id)
    if approval is None or approval["status"] != APPROVAL_PENDING:
        return False
    now = await db_now_async(conn, test_mode)
    if approval["deadline"] > now:
        return False
    await conn.execute(_EXPIRE_APPROVAL_SQL, (now, approval["id"]))
    await conn.execute(_EXPIRE_RUN_SQL, (run["id"],))
    cur = await conn.execute(_CARD_SQL, (run["id"],))
    card = await cur.fetchone()
    if card is not None:
        await conn.execute(_CARD_EDIT_SQL, (expired_card_text(card[1]), card[0]))
    await append_events_async(conn, Event(
        event_type=EV_APPROVAL_EXPIRED,
        tenant_id=run["tenant_id"],
        actor_type="system",
        actor_id=actor_id,
        subject={"run_id": run["id"], "approval_id": approval["id"]},
        payload={"deadline": format_timestamp(approval["deadline"]), "action": "none"},
    ))
    return True


async def expire_due_approvals(
    pool: AsyncConnectionPool, *, test_mode: bool, limit: int = EXPIRY_BATCH,
    run_ids: Sequence[str] | None = None,
) -> ExpiryOutcome:
    """Expire every due approval, one transaction per run (tick and startup sweep)."""
    outcome = ExpiryOutcome()
    if run_ids is None:
        async with pool.connection() as conn:
            run_ids = await due_run_ids(conn, test_mode=test_mode, limit=limit)
    for run_id in run_ids:
        try:
            async with pool.connection() as conn, conn.transaction():
                done = await expire_one(conn, run_id, test_mode=test_mode)
        except LedgerAppendError as exc:
            logs.log_event(log, "ledger_append_failed", logging.ERROR,
                           sqlstate=exc.sqlstate or "", context="T4", run_id=run_id)
            outcome.append_failures.append((run_id, exc.sqlstate))
            continue
        if done:
            outcome.expired.append(run_id)
            logs.log_event(log, "approval_expired", logging.INFO, run_id=run_id)
    return outcome

