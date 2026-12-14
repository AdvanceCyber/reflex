"""Test-agent identity gate: engage, status and clear (spec 12.9, 10.3) [REQ-CISO-007,
REQ-DSP-005, REQ-CISO-035].

The gate query is :func:`reflex.config.test_agent_gate` (one indexed scan of
every alert of ``REFLEX_TEST_AGENT_ID`` after the acknowledged baseline whose
``agent_name`` differs from ``REFLEX_TEST_AGENT_NAME``, QA G-18);
:func:`find_mismatch_async` is its asyncio form with the same SQL.

A failure fails closed on acts only; no process ever exits on a mismatch.

**Engage** (:func:`engage_async`), in the worker startup sweep and first in
every scheduler tick, in one transaction: lock ``settings.test_agent_gate``;
if ``failed`` is already true, write nothing (one notice and one set of ledger
entries per failure). Otherwise, on a mismatch:

1. ``test_agent_gate = {"failed": true, "alert_id": <newest mismatching alert>,
   "detected_at": <now>, baseline unchanged}``, ``updated_by
   system:test_agent_gate``, ledger ``config_changed {setting "test_agent_gate",
   old <JCS>, new <JCS>, note "test_agent_name_mismatch alert <id>"}``;
2. if ``dispatch_enabled`` is true: set it false and ledger ``config_changed
   {setting "dispatch_enabled", old "true", new "false", note
   "test_agent_name_mismatch"}``, same actor;
3. one 6.7 notice at priority 2.

The alert's reported name is alert-derived text: it is copied into neither the
setting nor the ledger; ``gate-status`` shows it through
:func:`reflex.domain.text.untrusted`.

**Status and clear** (:func:`status`, :func:`clear`) are the synchronous
bodies of ``reflex test-agent gate-status`` and ``gate-clear`` (12.8).
"""

from __future__ import annotations

import datetime as dt
import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

import psycopg
import rfc8785

from reflex import config, logs
from reflex.config import Settings
from reflex.constants import ACTOR_TEST_AGENT_GATE, EV_CONFIG_CHANGED
from reflex.domain.text import untrusted
from reflex.ledger.append import LedgerAppendError, append_events, append_events_async
from reflex.ledger.canonical import format_timestamp
from reflex.ledger.events import Event
from reflex.services.clock import db_now_async

log = logging.getLogger("reflex.test_agent_gate")

SETTING: Final = "test_agent_gate"
DEFAULT_VALUE: Final = {"failed": False, "alert_id": None, "detected_at": None,
                        "baseline_received_at": None, "baseline_alert_id": None}
NOTICE: Final = (
    "Reflex notice: alert {alert_id} from test agent {agent_id} reports a name other than the"
    " pinned one. Act kill switch engaged; intake and rollbacks continue."
    " Run: reflex test-agent gate-status"
)
MISMATCH_LIST_MAX: Final = 50
AGENT_NAME_LIMIT: Final = 64

_LOCK_SQL: Final = (
    "SELECT value FROM reflex.settings WHERE tenant_id IS NULL AND key = %s FOR UPDATE"
)
_GET_SQL: Final = "SELECT value FROM reflex.settings WHERE tenant_id IS NULL AND key = %s"
_PUT_SQL: Final = (
    "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
    " VALUES (NULL, %s, %s::jsonb, %s)"
    " ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value,"
    " updated_at = now(), updated_by = EXCLUDED.updated_by"
)
_NOTICE_SQL: Final = (
    "INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id, desired_text, priority)"
    " VALUES (%s, 'notice', %s, %s, 2)"
)
_MISMATCHES_SQL: Final = (
    "SELECT id, received_at, agent_name FROM reflex.alerts WHERE agent_id = %(pin)s"
    " AND (%(b_at)s::timestamptz IS NULL OR (received_at, id) > (%(b_at)s::timestamptz,"
    " %(b_id)s::uuid)) AND agent_name <> %(name)s"
    " ORDER BY received_at DESC, id DESC LIMIT %(limit)s"
)


def jcs(value: Any) -> str:
    return rfc8785.dumps(value).decode("utf-8")


def gate_value(raw: Any) -> dict[str, Any]:
    """The stored value with every 12.9 key present (missing keys take the seed value)."""
    value = dict(DEFAULT_VALUE)
    if isinstance(raw, Mapping):
        value.update({k: raw[k] for k in DEFAULT_VALUE if k in raw})
    return value


def _baseline(value: Mapping[str, Any]) -> tuple[Any, Any]:
    b_at, b_id = value.get("baseline_received_at"), value.get("baseline_alert_id")
    if b_at is None or b_id is None:
        return None, None
    return b_at, b_id


async def find_mismatch_async(conn: psycopg.AsyncConnection, settings: Settings
                              ) -> tuple[str, dt.datetime] | None:
    """Asyncio form of :func:`reflex.config.test_agent_gate` (same query, 10.3)."""
    if settings.test_agent_id is None:
        return None
    cur = await conn.execute(_GET_SQL, (SETTING,))
    row = await cur.fetchone()
    b_at, b_id = _baseline(gate_value(row[0] if row else None))
    cur = await conn.execute(config._GATE_SQL, {"pin": settings.test_agent_id, "b_at": b_at,
                                                "b_id": b_id, "name": settings.test_agent_name})
    found = await cur.fetchone()
    return None if found is None else (str(found[0]), found[1])


@dataclass(frozen=True)
class Engaged:
    """What :func:`engage_async` did on a new failure."""

    alert_id: str
    dispatch_switched_off: bool


async def engage_async(conn: psycopg.AsyncConnection, settings: Settings, *, chat_id: int,
                       tenant_id: str, test_mode: bool) -> Engaged | None:
    """12.9 Engage in the caller's open transaction; ``None`` when nothing was written."""
    cur = await conn.execute(_LOCK_SQL, (SETTING,))
    row = await cur.fetchone()
    old = gate_value(row[0] if row else None)
    if old["failed"] is True:
        return None
    found = await find_mismatch_async(conn, settings)
    if found is None:
        return None
    alert_id, _received_at = found
    now = await db_now_async(conn, test_mode)
    new = dict(old, failed=True, alert_id=alert_id, detected_at=format_timestamp(now))
    await conn.execute(_PUT_SQL, (SETTING, json.dumps(new), ACTOR_TEST_AGENT_GATE))
    events = [Event(
        event_type=EV_CONFIG_CHANGED, tenant_id=tenant_id, actor_type="system",
        actor_id=ACTOR_TEST_AGENT_GATE,
        payload={"setting": SETTING, "old": jcs(old), "new": jcs(new),
                 "note": f"test_agent_name_mismatch alert {alert_id}"},
    )]
    cur = await conn.execute(_LOCK_SQL, ("dispatch_enabled",))
    switch = await cur.fetchone()
    switched = switch is not None and switch[0] is True
    if switched:
        await conn.execute(_PUT_SQL, ("dispatch_enabled", "false", ACTOR_TEST_AGENT_GATE))
        events.append(Event(
            event_type=EV_CONFIG_CHANGED, tenant_id=tenant_id, actor_type="system",
            actor_id=ACTOR_TEST_AGENT_GATE,
            payload={"setting": "dispatch_enabled", "old": "true", "new": "false",
                     "note": "test_agent_name_mismatch"},
        ))
    await conn.execute(_NOTICE_SQL, (tenant_id, chat_id, NOTICE.format(
        alert_id=alert_id, agent_id=settings.test_agent_id)))
    await append_events_async(conn, events)
    return Engaged(alert_id=alert_id, dispatch_switched_off=switched)


# --------------------------------------------------------------------------
# CLI bodies (synchronous)
# --------------------------------------------------------------------------
def status(conn: psycopg.Connection, settings: Settings) -> dict[str, Any]:
    """The ``gate-status`` JSON of 12.9 (read-only)."""
    row = conn.execute(_GET_SQL, (SETTING,)).fetchone()
    value = gate_value(row[0] if row else None)
    mismatches: list[dict[str, Any]] = []
    if settings.test_agent_id is not None:
        b_at, b_id = _baseline(value)
        rows = conn.execute(_MISMATCHES_SQL, {
            "pin": settings.test_agent_id, "b_at": b_at, "b_id": b_id,
            "name": settings.test_agent_name, "limit": MISMATCH_LIST_MAX}).fetchall()
        mismatches = [{"alert_id": str(alert_id), "received_at": format_timestamp(received),
                       "agent_name": untrusted(name, AGENT_NAME_LIMIT)}
                      for alert_id, received, name in rows]
    return {
        "failed": value["failed"] is True,
        "alert_id": value["alert_id"],
        "detected_at": value["detected_at"],
        "baseline_received_at": value["baseline_received_at"],
        "baseline_alert_id": value["baseline_alert_id"],
        "pinned_agent_id": settings.test_agent_id,
        "pinned_agent_name": settings.test_agent_name,
        "mismatches": mismatches,
    }


class GateNotFailed(Exception):
    """``gate-clear`` while ``failed`` is false (exit 1, ``test_agent_gate_not_failed``)."""


class GateStillFailing(Exception):
    """``gate-clear`` while the gate still fails and no matching ``--accept-alert``."""

    def __init__(self, alert_id: str) -> None:
        super().__init__(alert_id)
        self.alert_id = alert_id


def clear(conn: psycopg.Connection, settings: Settings, *, reason: str,
          accept_alert: str | None, actor_id: str, tenant_id: str) -> tuple[dict, int]:
    """12.9 recovery in the caller's open transaction; returns ``(new value, ledger seq)``.

    Raises :class:`GateNotFailed` or :class:`GateStillFailing`; nothing is
    written in either case.
    """
    row = conn.execute(_LOCK_SQL, (SETTING,)).fetchone()
    old = gate_value(row[0] if row else None)
    if old["failed"] is not True:
        raise GateNotFailed()
    found = config.test_agent_gate(conn, settings)
    new = dict(old, failed=False, alert_id=None, detected_at=None)
    if found is not None:
        alert_id, received_at = found
        if accept_alert is None or accept_alert.strip().lower() != alert_id:
            raise GateStillFailing(alert_id)
        new["baseline_received_at"] = format_timestamp(received_at)
        new["baseline_alert_id"] = alert_id
    conn.execute(_PUT_SQL, (SETTING, json.dumps(new), actor_id))
    result = append_events(conn, Event(
        event_type=EV_CONFIG_CHANGED, tenant_id=tenant_id, actor_type="cli", actor_id=actor_id,
        payload={"setting": SETTING, "old": jcs(old), "new": jcs(new), "note": reason},
    ))
    return new, result.entries[-1].seq


# --------------------------------------------------------------------------
# Worker step: startup sweep item 1 and the first tick step (4.5, 12.9)
# --------------------------------------------------------------------------
async def gate_step(ctx: Any) -> Engaged | None:
    """Engage in its own transaction; after commit log ``test_agent_name_mismatch``.

    ``ctx`` is the worker's :class:`reflex.worker.scheduler.WorkerContext`. A
    ledger append failure takes the 12.5.1 path and the gate stays due for the
    next tick. The worker keeps running whatever the result.
    """
    try:
        async with ctx.pool.connection() as conn, conn.transaction():
            engaged = await engage_async(conn, ctx.settings, chat_id=ctx.chat_id,
                                         tenant_id=ctx.tenant_id, test_mode=ctx.test_mode)
    except LedgerAppendError as exc:
        await ctx.append_failed(exc.sqlstate, "test_agent_gate")
        return None
    if engaged is not None:
        logs.log_event(log, "test_agent_name_mismatch", logging.ERROR,
                       alert_id=engaged.alert_id,
                       dispatch_switched_off=str(engaged.dispatch_switched_off).lower())
    return engaged
