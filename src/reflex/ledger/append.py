"""Ledger append (spec 3.7, 3.5, 12.5.1) [REQ-LED-001, REQ-LED-003, REQ-LED-004, REQ-LED-005].

:func:`append_events` runs as the last step of the state-changing
transaction:

1. validate every event against ``schemas/ledger-events.json``;
2. ``pg_advisory_xact_lock(LOCK_LEDGER_APPEND)`` (taken last, spec 3.5);
3. read ``ledger_head`` and ``date_trunc('microseconds', clock_timestamp())``
   (SELECT only; the link guard re-checks under its own row lock);
4. per event: canonical object with ``seq = head.seq + 1`` and
   ``prev_hash = head.hash``, ``canonical`` and ``hash``, ``INSERT``, advance
   the local head;
5. return; the caller commits. Any failure raises and the caller's
   transaction rolls back in full, state change included (REQ-LED-003).

A database error from the head read or the ``INSERT`` is raised as
:class:`LedgerAppendError` carrying the SQLSTATE, the signal for the 12.5.1
append-failure path. Validation problems raise
:class:`~reflex.ledger.events.LedgerEventError` before any lock is taken.

No network I/O may run inside a transaction that holds the ledger lock.
"""

from __future__ import annotations

import datetime as dt
import json
import time
from collections.abc import Sequence
from dataclasses import dataclass

import psycopg

from reflex.constants import LOCK_LEDGER_APPEND
from reflex.db.tx import advisory_xact_lock, advisory_xact_lock_async
from reflex.ledger.canonical import canonical_object, canonicalise, entry_hash
from reflex.ledger.events import Event, LedgerEventError, PreparedEvent, prepare

HEAD_SQL = (
    "SELECT seq, hash, date_trunc('microseconds', clock_timestamp())"
    " FROM reflex.ledger_head WHERE id = '00000000-0000-4000-8000-00000000c0de'"
)
INSERT_SQL = (
    "INSERT INTO reflex.ledger (seq, occurred_at, tenant_id, event_type, actor_type, actor_id,"
    " subject, payload, canonical, prev_hash, hash)"
    " VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s)"
)


class LedgerAppendError(RuntimeError):
    """The ledger head read or insert failed; the whole transaction must roll back.

    ``sqlstate`` is the PostgreSQL error code (``P0001`` for a link-guard
    rejection, for example), or ``None`` when the server gave none.
    """

    def __init__(self, message: str, sqlstate: str | None) -> None:
        super().__init__(message)
        self.sqlstate = sqlstate


@dataclass(frozen=True)
class AppendedEntry:
    """One written ledger row."""

    seq: int
    hash: bytes
    prev_hash: bytes
    occurred_at: dt.datetime
    event_type: str
    canonical: str


@dataclass(frozen=True)
class AppendResult:
    """What :func:`append_events` wrote.

    ``lock_acquired_ns`` is ``time.monotonic_ns()`` taken when the ledger lock
    was granted; a caller (or the AT-014 test hook) subtracts it from the
    same clock read after commit to get the lock-hold time.
    """

    entries: tuple[AppendedEntry, ...]
    lock_acquired_ns: int

    @property
    def head(self) -> tuple[int, bytes]:
        last = self.entries[-1]
        return last.seq, last.hash


def _prepare_all(events: Sequence[Event]) -> list[PreparedEvent]:
    if isinstance(events, Event):
        events = [events]
    prepared = [prepare(event) for event in events]
    if not prepared:
        raise LedgerEventError("append_events needs at least one event")
    return prepared


def _rows(
    prepared: Sequence[PreparedEvent], head_seq: int, head_hash: bytes, now: dt.datetime
) -> list[tuple[tuple, AppendedEntry]]:
    rows = []
    seq, prev = head_seq, bytes(head_hash)
    for ev in prepared:
        seq += 1
        obj = canonical_object(
            seq=seq,
            prev_hash=prev,
            occurred_at=now,
            tenant_id=ev.tenant_id,
            event_type=ev.event_type,
            actor_type=ev.actor_type,
            actor_id=ev.actor_id,
            subject=ev.subject,
            payload=ev.payload,
        )
        canonical = canonicalise(obj)
        digest = entry_hash(prev, canonical)
        params = (
            seq, now, ev.tenant_id, ev.event_type, ev.actor_type, ev.actor_id,
            json.dumps(obj["subject"]), json.dumps(obj["payload"]), canonical, prev, digest,
        )
        rows.append((params, AppendedEntry(seq, digest, prev, now, ev.event_type, canonical)))
        prev = digest
    return rows


def _wrap(exc: psycopg.Error, step: str) -> LedgerAppendError:
    sqlstate = getattr(exc, "sqlstate", None)
    diag = getattr(exc, "diag", None)
    primary = getattr(diag, "message_primary", None) if diag is not None else None
    return LedgerAppendError(f"ledger {step} failed: {primary or type(exc).__name__}", sqlstate)


def _head(row: tuple | None) -> tuple[int, bytes, dt.datetime]:
    if row is None:
        raise LedgerAppendError("ledger head failed: ledger_head_missing", "P0001")
    return int(row[0]), bytes(row[1]), row[2]


def append_events(conn: psycopg.Connection, events: Sequence[Event] | Event) -> AppendResult:
    """Append ``events`` in order inside the caller's open transaction (spec 3.7)."""
    prepared = _prepare_all(events)
    advisory_xact_lock(conn, LOCK_LEDGER_APPEND)
    acquired = time.monotonic_ns()
    try:
        head_seq, head_hash, now = _head(conn.execute(HEAD_SQL).fetchone())
    except psycopg.Error as exc:
        raise _wrap(exc, "head read") from exc
    entries = []
    for params, entry in _rows(prepared, head_seq, head_hash, now):
        try:
            conn.execute(INSERT_SQL, params)
        except psycopg.Error as exc:
            raise _wrap(exc, "insert") from exc
        entries.append(entry)
    return AppendResult(tuple(entries), acquired)


async def append_events_async(
    conn: psycopg.AsyncConnection, events: Sequence[Event] | Event
) -> AppendResult:
    """Asyncio form of :func:`append_events`."""
    prepared = _prepare_all(events)
    await advisory_xact_lock_async(conn, LOCK_LEDGER_APPEND)
    acquired = time.monotonic_ns()
    try:
        cur = await conn.execute(HEAD_SQL)
        head_seq, head_hash, now = _head(await cur.fetchone())
    except psycopg.Error as exc:
        raise _wrap(exc, "head read") from exc
    entries = []
    for params, entry in _rows(prepared, head_seq, head_hash, now):
        try:
            await conn.execute(INSERT_SQL, params)
        except psycopg.Error as exc:
            raise _wrap(exc, "insert") from exc
        entries.append(entry)
    return AppendResult(tuple(entries), acquired)
