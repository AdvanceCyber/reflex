"""Incident lookup, creation and attach (spec 5.4.4 steps 3 and 4) [REQ-INTAKE-005].

Inside the intake transaction, under the grouping lock:

- :func:`find_open_for_update` returns the newest open incident of the same
  tenant and group key whose ``last_seen`` is at least ``received_at − 900 s``,
  locked ``FOR UPDATE``;
- :func:`open_incident` inserts a new one with ``first_seen = last_seen =
  received_at``;
- :func:`attach_alert` applies one alert: ``alert_count + 1``, ``max_level =
  greatest(...)``, ``last_seen = received_at``, and the rule and agent IDs
  appended when absent.

Idle close (REQ-INTAKE-009) is a scheduler job (spec 4.3, 12.4): :func:`close_idle_incidents`.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from typing import Final
from uuid import UUID

import psycopg
from psycopg import sql

from reflex.constants import (
    ACTOR_SCHEDULER,
    EV_INCIDENT_CLOSED,
    INCIDENT_CLOSE_REASON_IDLE,
    INCIDENT_IDLE_CLOSE_S,
)
from reflex.ledger.append import LedgerAppendError, append_events_async
from reflex.ledger.events import Event
from reflex.services.clock import db_now_async, now_sql
from reflex.services.grouping import GROUP_SRCIP, GroupKey

INCIDENT_GROUPING_WINDOW_S: Final = 900

_FIND_SRCIP_SQL: Final = (
    "SELECT id FROM reflex.incidents"
    " WHERE tenant_id = %s AND status = 'open' AND group_key_type = 'srcip'"
    " AND srcip = %s::inet AND last_seen >= %s - make_interval(secs => %s)"
    " ORDER BY last_seen DESC LIMIT 1 FOR UPDATE"
)
_FIND_RULE_AGENT_SQL: Final = (
    "SELECT id FROM reflex.incidents"
    " WHERE tenant_id = %s AND status = 'open' AND group_key_type = 'rule_agent'"
    " AND rule_agent_key = %s AND last_seen >= %s - make_interval(secs => %s)"
    " ORDER BY last_seen DESC LIMIT 1 FOR UPDATE"
)
_INSERT_SQL: Final = (
    "INSERT INTO reflex.incidents (tenant_id, group_key_type, srcip, rule_agent_key,"
    " first_seen, last_seen, alert_count, max_level)"
    " VALUES (%s, %s, %s::inet, %s, %s, %s, 0, %s) RETURNING id"
)
_ATTACH_SQL: Final = (
    "UPDATE reflex.incidents SET"
    " alert_count = alert_count + 1,"
    " max_level = greatest(max_level, %(level)s),"
    " last_seen = %(received_at)s,"
    " rule_ids = CASE WHEN %(rule_id)s = ANY(rule_ids) THEN rule_ids"
    "   ELSE array_append(rule_ids, %(rule_id)s::text) END,"
    " agent_ids = CASE WHEN %(agent_id)s = ANY(agent_ids) THEN agent_ids"
    "   ELSE array_append(agent_ids, %(agent_id)s::text) END"
    " WHERE id = %(id)s"
)


@dataclass(frozen=True)
class IncidentRef:
    """The incident an alert attaches to; ``opened`` when this transaction created it."""

    id: UUID
    opened: bool


def _srcip_text(key: GroupKey) -> str | None:
    return None if key.srcip is None else str(key.srcip)


async def find_open_for_update(
    conn: psycopg.AsyncConnection, tenant_id: str, key: GroupKey, received_at: dt.datetime
) -> UUID | None:
    """The newest open incident of ``key`` inside the 900 s window, row-locked."""
    if key.kind == GROUP_SRCIP:
        params = (tenant_id, _srcip_text(key), received_at, INCIDENT_GROUPING_WINDOW_S)
        cur = await conn.execute(_FIND_SRCIP_SQL, params)
    else:
        params = (tenant_id, key.rule_agent_key, received_at, INCIDENT_GROUPING_WINDOW_S)
        cur = await conn.execute(_FIND_RULE_AGENT_SQL, params)
    row = await cur.fetchone()
    return None if row is None else row[0]


async def open_incident(
    conn: psycopg.AsyncConnection,
    tenant_id: str,
    key: GroupKey,
    received_at: dt.datetime,
    level: int,
) -> UUID:
    """Insert a new open incident for ``key`` (counters are set by :func:`attach_alert`)."""
    cur = await conn.execute(
        _INSERT_SQL,
        (tenant_id, key.kind, _srcip_text(key), key.rule_agent_key, received_at, received_at,
         level),
    )
    row = await cur.fetchone()
    if row is None:  # INSERT … RETURNING always yields the row
        raise RuntimeError("incident insert returned no row")
    return row[0]


async def find_or_open(
    conn: psycopg.AsyncConnection,
    tenant_id: str,
    key: GroupKey,
    received_at: dt.datetime,
    level: int,
) -> IncidentRef:
    """Step 3 of 5.4.4: attach to the open incident in the window, else open one."""
    existing = await find_open_for_update(conn, tenant_id, key, received_at)
    if existing is not None:
        return IncidentRef(id=existing, opened=False)
    return IncidentRef(id=await open_incident(conn, tenant_id, key, received_at, level),
                       opened=True)


async def attach_alert(
    conn: psycopg.AsyncConnection,
    incident_id: UUID,
    *,
    received_at: dt.datetime,
    level: int,
    rule_id: str,
    agent_id: str,
) -> None:
    """Step 4 of 5.4.4: update the incident's counters for one new alert."""
    await conn.execute(
        _ATTACH_SQL,
        {"id": incident_id, "received_at": received_at, "level": level, "rule_id": rule_id,
         "agent_id": agent_id},
    )


# --------------------------------------------------------------------------
# Idle close (spec 4.3, 12.4) [REQ-INTAKE-009] (WP-10)
# --------------------------------------------------------------------------
IDLE_CLOSE_BATCH: Final = 200

# A run blocks the close unless it is terminal: denied, expired, dispatch_blocked,
# dispatch_failed, rolled_back, or failed with empty affected_agents (4.1).
_LIVE_RUN: Final = sql.SQL(
    "EXISTS (SELECT 1 FROM reflex.runs r WHERE r.incident_id = i.id"
    " AND NOT (r.state IN ('denied','expired','dispatch_blocked','dispatch_failed','rolled_back')"
    " OR (r.state = 'failed' AND pg_catalog.cardinality(r.affected_agents) = 0)))"
)
_IDLE: Final = (
    "i.status = 'open' AND i.last_seen < {now} - make_interval(secs => %s) AND NOT {live}"
)
_CLOSE_SQL: Final = (
    "UPDATE reflex.incidents SET status = 'closed', closed_at = %s, close_reason = %s"
    " WHERE id = %s"
)


def _idle_candidates_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT i.id FROM reflex.incidents i WHERE " + _IDLE + " ORDER BY i.last_seen, i.id"
        " LIMIT %s"
    ).format(now=now_sql(test_mode), live=_LIVE_RUN)


def _idle_lock_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT i.id, i.tenant_id, i.alert_count FROM reflex.incidents i"
        " WHERE i.id = %s AND " + _IDLE + " FOR UPDATE OF i"
    ).format(now=now_sql(test_mode), live=_LIVE_RUN)


async def close_idle_one(
    conn: psycopg.AsyncConnection, incident_id: UUID | str, *, test_mode: bool
) -> bool:
    """Close one idle incident inside the caller's transaction; ``False`` if no longer idle.

    The row lock and the re-checked conditions make a concurrent intake attach
    or a second scheduler harmless: the incident is closed once, with one
    ``incident_closed``.
    """
    cur = await conn.execute(_idle_lock_sql(test_mode), (str(incident_id), INCIDENT_IDLE_CLOSE_S))
    row = await cur.fetchone()
    if row is None:
        return False
    inc_id, tenant_id, alert_count = row
    now = await db_now_async(conn, test_mode)
    await conn.execute(_CLOSE_SQL, (now, INCIDENT_CLOSE_REASON_IDLE, inc_id))
    await append_events_async(conn, Event(
        event_type=EV_INCIDENT_CLOSED, tenant_id=tenant_id, actor_type="system",
        actor_id=ACTOR_SCHEDULER, subject={"incident_id": inc_id},
        payload={"reason": INCIDENT_CLOSE_REASON_IDLE, "alert_count": int(alert_count)},
    ))
    return True


async def close_idle_incidents(
    pool, *, test_mode: bool, limit: int = IDLE_CLOSE_BATCH
) -> tuple[list[str], list[tuple[str, str | None]]]:
    """Close every idle incident, one transaction each (every scheduler tick, 12.4).

    Returns ``(closed_ids, append_failures)``, an append failure being
    ``(incident_id, sqlstate)``: that incident stays open and is retried next tick.
    """
    async with pool.connection() as conn:
        cur = await conn.execute(_idle_candidates_sql(test_mode), (INCIDENT_IDLE_CLOSE_S, limit))
        candidates = [row[0] for row in await cur.fetchall()]
    closed: list[str] = []
    failures: list[tuple[str, str | None]] = []
    for incident_id in candidates:
        try:
            async with pool.connection() as conn, conn.transaction():
                done = await close_idle_one(conn, incident_id, test_mode=test_mode)
        except LedgerAppendError as exc:
            failures.append((str(incident_id), exc.sqlstate))
            continue
        if done:
            closed.append(str(incident_id))
    return closed, failures
