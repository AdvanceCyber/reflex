"""Flush the host watchdog's spool into the ledger; hand back button presses (erratum E-04).

Back end of ``reflex watchdog sync`` (:mod:`reflex.cli.commands.watchdog`),
which the host watchdog runs inside the worker container every minute with
its spool on stdin.

Idempotency: every spooled event carries ``event_id`` (a UUID, repeated as
payload ``event_id``). One transaction takes ``LOCK_LEDGER_APPEND`` first,
looks up which of the batch's IDs the ledger already holds (index
``ledger_watchdog_event_id_uq``, migration 0003), and appends only the
others through :func:`reflex.ledger.append.append_events`. A flush repeated
after a lost reply therefore reports the same IDs as ``present`` and writes
nothing twice; the unique index is the backstop if anything else tried.

Only the three host event types are accepted, always with actor
``system:watchdog`` and tenant zero: the host cannot forge a button press.
An event that fails validation is reported as ``rejected`` and the rest of
the batch is still written.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final

import psycopg

from reflex.constants import (
    ACTOR_WATCHDOG,
    LOCK_LEDGER_APPEND,
    TENANT_ZERO_ID,
    WATCHDOG_HOST_EVENTS,
)
from reflex.db.tx import advisory_xact_lock
from reflex.ledger.append import append_events
from reflex.ledger.canonical import format_timestamp
from reflex.ledger.events import Event, LedgerEventError, prepare

MAX_EVENTS: Final = 500
MAX_REQUESTS: Final = 100
_TYPES_SQL: Final = ("('watchdog_alert_sent','watchdog_snoozed','watchdog_resolved',"
                     "'watchdog_button_pressed')")
PRESENT_SQL: Final = (
    "SELECT payload->>'event_id' FROM reflex.ledger"
    f" WHERE event_type IN {_TYPES_SQL} AND (payload->>'event_id') = ANY(%s)"
)
HEAD_SQL: Final = (
    "SELECT seq FROM reflex.ledger_head WHERE id = '00000000-0000-4000-8000-00000000c0de'"
)
REQUESTS_SQL: Final = (
    "SELECT seq, occurred_at, actor_id, payload FROM reflex.ledger"
    " WHERE seq > %s AND event_type = 'watchdog_button_pressed'"
    " AND payload->>'outcome' = 'accepted' ORDER BY seq LIMIT %s"
)


class SyncInputError(ValueError):
    """The stdin batch is not a list of JSON objects."""


@dataclass
class SyncReport:
    appended: list[str] = field(default_factory=list)
    present: list[str] = field(default_factory=list)
    rejected: list[dict[str, str]] = field(default_factory=list)
    requests: list[dict[str, Any]] = field(default_factory=list)
    head_seq: int = 0

    def to_json(self) -> dict[str, Any]:
        return {"appended": self.appended, "present": self.present, "rejected": self.rejected,
                "requests": self.requests, "head_seq": self.head_seq}


def to_event(record: Any) -> tuple[str, Event]:
    """Validate one spool record into a ledger :class:`Event` (raises ``LedgerEventError``)."""
    if not isinstance(record, Mapping):
        raise LedgerEventError("record is not an object")
    event_id = record.get("event_id")
    try:
        event_id = str(uuid.UUID(str(event_id)))
    except ValueError:
        raise LedgerEventError("event_id is not a UUID") from None
    event_type = record.get("event_type")
    if event_type not in WATCHDOG_HOST_EVENTS:
        raise LedgerEventError(f"event type {event_type!r} is not a host watchdog event")
    payload = record.get("payload")
    if not isinstance(payload, Mapping) or payload.get("event_id") != event_id:
        raise LedgerEventError("payload.event_id must equal event_id")
    event = Event(event_type=event_type, tenant_id=TENANT_ZERO_ID, actor_type="system",
                  actor_id=ACTOR_WATCHDOG, payload=dict(payload))
    prepare(event)
    return event_id, event


def flush(conn: psycopg.Connection, records: Iterable[Any]) -> SyncReport:
    """Append the not-yet-present events of ``records`` in one transaction."""
    report = SyncReport()
    valid: list[tuple[str, Event]] = []
    seen: set[str] = set()
    for record in list(records)[:MAX_EVENTS]:
        raw_id = record.get("event_id") if isinstance(record, Mapping) else None
        try:
            event_id, event = to_event(record)
        except LedgerEventError as exc:
            report.rejected.append({"event_id": str(raw_id), "error": str(exc)[:300]})
            continue
        if event_id in seen:
            continue  # the same record twice in one batch: write it once
        seen.add(event_id)
        valid.append((event_id, event))
    if not valid:
        return report
    with conn.transaction():
        advisory_xact_lock(conn, LOCK_LEDGER_APPEND)
        rows = conn.execute(PRESENT_SQL, ([eid for eid, _ in valid],)).fetchall()
        present = {r[0] for r in rows}
        new = [(eid, ev) for eid, ev in valid if eid not in present]
        if new:
            append_events(conn, [ev for _, ev in new])
    report.present = [eid for eid, _ in valid if eid in present]
    report.appended = [eid for eid, _ in new]
    return report


def requests_after(conn: psycopg.Connection, after_seq: int) -> tuple[list[dict[str, Any]], int]:
    """Accepted presses with ``seq > after_seq`` (none when ``after_seq`` is -1) and the head."""
    head_row = conn.execute(HEAD_SQL).fetchone()
    head = int(head_row[0]) if head_row else 0
    if after_seq < 0:
        return [], head
    out = []
    for seq, occurred_at, actor_id, payload in conn.execute(
            REQUESTS_SQL, (after_seq, MAX_REQUESTS)).fetchall():
        out.append({"seq": int(seq), "occurred_at": format_timestamp(occurred_at),
                    "actor_id": actor_id, "alert_ref": payload.get("alert_ref"),
                    "action": payload.get("action"), "event_id": payload.get("event_id")})
    return out, head


def sync(conn: psycopg.Connection, records: Iterable[Any], after_seq: int) -> SyncReport:
    """Flush, then read presses and the head (after the flush, so the head includes it)."""
    report = flush(conn, records)
    report.requests, report.head_seq = requests_after(conn, after_seq)
    return report

