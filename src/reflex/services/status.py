"""Status body and health decisions (spec 5.8, 12.2) [REQ-OPS-002, REQ-INTAKE-006,
REQ-INTAKE-007, REQ-OPS-004, REQ-OPS-010, REQ-TG-002, REQ-CISO-012, REQ-CISO-014].

Implemented once and used by both API services (``/livez``, ``/healthz``, and
the operator's ``GET /api/v1/status``) and by ``reflex status``:

- :func:`collect` / :func:`collect_async` build the 5.8.1 status body;
- :func:`livez_async` answers "process up and ``SELECT 1`` within 2 s";
- :func:`healthz_async` answers ``ok`` or ``degraded`` by the 5.8.2 rule.

Every figure is read in one ``READ ONLY`` transaction (:class:`Snapshot`), and
every decision is a pure function of that snapshot, so the sync and asyncio
forms cannot drift apart. Time is database time (spec 0); test builds read
the frozen ``reflex.test_now`` GUC through :func:`reflex.services.clock.now_sql`.
"""

from __future__ import annotations

import asyncio
import datetime as dt
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final

import psycopg
from psycopg import sql
from psycopg_pool import AsyncConnectionPool, PoolTimeout

from reflex.constants import TENANT_ZERO_ID
from reflex.ledger.canonical import format_timestamp
from reflex.services.clock import now_sql

DB_PROBE_TIMEOUT_S: Final = 2.0  # `SELECT 1` within 2 s (5.8.1 `db`, 5.8.2 `/livez`)
SCHEDULER_STALE_S: Final = 60  # 5.8.2: tick older than 60 s is degraded
BACKUP_STALE_S: Final = 26 * 3600  # 5.8.2: last successful backup older than 26 h
TELEGRAM_POLL_STALE_S: Final = 90  # 5.8.1 `telegram`: `ok` older than 90 s is `error` (A-32)

DB_OK: Final = "ok"
DB_UNREACHABLE: Final = "unreachable"
HEALTH_OK: Final = "ok"
HEALTH_DEGRADED: Final = "degraded"
LIVE: Final = "live"
DOWN: Final = "down"

STATUS_FIELDS: Final = (
    "db", "last_alert_received_at", "intake_stale", "scheduler_last_tick_at", "telegram",
    "dispatch_enabled", "integrity_failed", "test_agent_gate_failed", "ledger_head_seq",
    "last_verify", "last_backup_at", "generated_at",
)

_PROBE_SQL: Final = "SELECT 1"
_READ_ONLY_SQL: Final = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
_TIMEOUT_SQL: Final = "SET LOCAL statement_timeout = 2000"
_SETTINGS_SQL: Final = "SELECT key, value FROM reflex.settings WHERE tenant_id IS NULL"


def _snapshot_query(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT {now},"
        " (SELECT max(received_at) FROM reflex.alerts),"
        " (SELECT created_at FROM reflex.tenants WHERE id = %s),"
        " (SELECT seq FROM reflex.ledger_head"
        "   WHERE id = '00000000-0000-4000-8000-00000000c0de'),"
        " ts.poller_status, ts.last_poll_at"
        " FROM (SELECT 1) AS one LEFT JOIN reflex.telegram_state AS ts ON true"
    ).format(now=now_sql(test_mode))


class StatusReadError(RuntimeError):
    """The database answered the probe but the status read failed."""


@dataclass(frozen=True)
class Snapshot:
    """Everything the status body and the health rule read, from one transaction."""

    now: dt.datetime
    last_alert_received_at: dt.datetime | None
    tenant_zero_created_at: dt.datetime | None
    ledger_head_seq: int | None
    poller_status: str | None
    last_poll_at: dt.datetime | None
    settings: Mapping[str, Any] = field(default_factory=dict)


# --------------------------------------------------------------------------
# Setting values
# --------------------------------------------------------------------------
def parse_timestamp(value: Any) -> dt.datetime | None:
    """A timestamp held in a JSON setting (ISO 8601 text, ``Z`` allowed), else ``None``."""
    if not isinstance(value, str) or not value:
        return None
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed


def _ts(value: dt.datetime | None) -> str | None:
    return None if value is None else format_timestamp(value)


def _flag(settings: Mapping[str, Any], key: str) -> bool:
    return settings.get(key) is True


def gate_failed(settings: Mapping[str, Any]) -> bool:
    """``settings.test_agent_gate.failed`` (12.9)."""
    gate = settings.get("test_agent_gate")
    return isinstance(gate, Mapping) and gate.get("failed") is True


def scheduler_last_tick(settings: Mapping[str, Any]) -> dt.datetime | None:
    """``settings.scheduler_last_tick_at``: a JSON timestamp string, or an ``{"at": …}`` object."""
    value = settings.get("scheduler_last_tick_at")
    if isinstance(value, Mapping):
        value = value.get("at")
    return parse_timestamp(value)


def last_backup(settings: Mapping[str, Any]) -> tuple[bool | None, dt.datetime | None]:
    """``(ok, finished_at)`` of ``settings.last_backup`` (the copied 12.3 status file).

    ``(None, None)`` when no backup run has been recorded yet.
    """
    value = settings.get("last_backup")
    if not isinstance(value, Mapping):
        return None, None
    ok = value.get("ok")
    return (ok is True), parse_timestamp(value.get("finished_at"))


def last_backup_at(settings: Mapping[str, Any]) -> dt.datetime | None:
    """``finished_at`` of the last successful run, ``None`` when the last run failed or none ran."""
    ok, finished = last_backup(settings)
    return finished if ok else None


def telegram_status(snapshot: Snapshot) -> str:
    """The 5.8.1 ``telegram`` field (A-32)."""
    if snapshot.settings.get("telegram_enabled") is False:
        return "disabled"
    status = snapshot.poller_status
    if status is None or status == "starting":
        return "error"
    if status == "ok":
        if snapshot.last_poll_at is None:
            return "error"
        age = (snapshot.now - snapshot.last_poll_at).total_seconds()
        return "ok" if age <= TELEGRAM_POLL_STALE_S else "error"
    return status


def intake_stale(snapshot: Snapshot, stale_after_s: int) -> bool:
    """``now − last_alert_received_at > stale_after_s``; with no alert, from tenant zero's birth."""
    since = snapshot.last_alert_received_at or snapshot.tenant_zero_created_at
    if since is None:
        return False
    return (snapshot.now - since).total_seconds() > stale_after_s


# --------------------------------------------------------------------------
# Status body (5.8.1)
# --------------------------------------------------------------------------
def build_status(snapshot: Snapshot, *, stale_after_s: int) -> dict[str, Any]:
    """The 5.8.1 body from one snapshot, fields in the spec order."""
    settings = snapshot.settings
    last_verify = settings.get("last_verify")
    return {
        "db": DB_OK,
        "last_alert_received_at": _ts(snapshot.last_alert_received_at),
        "intake_stale": intake_stale(snapshot, stale_after_s),
        "scheduler_last_tick_at": _ts(scheduler_last_tick(settings)),
        "telegram": telegram_status(snapshot),
        "dispatch_enabled": _flag(settings, "dispatch_enabled"),
        "integrity_failed": _flag(settings, "integrity_failed"),
        "test_agent_gate_failed": gate_failed(settings),
        "ledger_head_seq": snapshot.ledger_head_seq,
        "last_verify": dict(last_verify) if isinstance(last_verify, Mapping) else None,
        "last_backup_at": _ts(last_backup_at(settings)),
        "generated_at": format_timestamp(snapshot.now),
    }


def unreachable_status(now: dt.datetime | None = None) -> dict[str, Any]:
    """The body when ``SELECT 1`` does not answer within 2 s: nothing else is known."""
    body: dict[str, Any] = dict.fromkeys(STATUS_FIELDS)
    body["db"] = DB_UNREACHABLE
    body["generated_at"] = format_timestamp(now or dt.datetime.now(dt.UTC))
    return body


# --------------------------------------------------------------------------
# Health (5.8.2)
# --------------------------------------------------------------------------
def degraded_reasons(snapshot: Snapshot, *, uptime_s: float) -> list[str]:
    """Every 5.8.2 condition that holds (an empty list is healthy). Never exposed over HTTP."""
    reasons: list[str] = []
    settings = snapshot.settings
    tick = scheduler_last_tick(settings)
    if tick is None:
        if uptime_s > SCHEDULER_STALE_S:
            reasons.append("scheduler_never_ticked")
    elif (snapshot.now - tick).total_seconds() > SCHEDULER_STALE_S:
        reasons.append("scheduler_stale")
    if _flag(settings, "integrity_failed"):
        reasons.append("integrity_failed")
    ok, finished = last_backup(settings)
    if ok is False:
        reasons.append("backup_failed")
    else:
        # Until the first backup exists, count from tenant zero's created_at (A-23).
        since = finished if ok else snapshot.tenant_zero_created_at
        if since is None or (snapshot.now - since).total_seconds() > BACKUP_STALE_S:
            reasons.append("backup_stale")
    return reasons


# --------------------------------------------------------------------------
# Database reads
# --------------------------------------------------------------------------
def _snapshot_from(row: tuple, settings_rows: list[tuple]) -> Snapshot:
    now, last_alert, t0_created, head_seq, poller_status, last_poll = row
    return Snapshot(
        now=now,
        last_alert_received_at=last_alert,
        tenant_zero_created_at=t0_created,
        ledger_head_seq=None if head_seq is None else int(head_seq),
        poller_status=poller_status,
        last_poll_at=last_poll,
        settings={key: value for key, value in settings_rows},
    )


def probe(conn: psycopg.Connection) -> bool:
    """``SELECT 1`` with a 2 s statement timeout on an idle connection."""
    try:
        with conn.transaction():
            conn.execute(_TIMEOUT_SQL)
            conn.execute(_PROBE_SQL).fetchone()
    except psycopg.Error:
        return False
    return True


def read_snapshot(conn: psycopg.Connection, *, test_mode: bool) -> Snapshot:
    """Read the :class:`Snapshot` in one read-only transaction (idle connection)."""
    with conn.transaction():
        conn.execute(_READ_ONLY_SQL)
        conn.execute(_TIMEOUT_SQL)
        row = conn.execute(_snapshot_query(test_mode), (TENANT_ZERO_ID,)).fetchone()
        settings_rows = conn.execute(_SETTINGS_SQL).fetchall()
    return _snapshot_from(row, settings_rows)


def collect(
    conn: psycopg.Connection | None, *, test_mode: bool, stale_after_s: int
) -> dict[str, Any]:
    """The 5.8.1 body; ``conn`` is ``None`` when the connection could not be opened."""
    if conn is None or not probe(conn):
        return unreachable_status()
    try:
        snapshot = read_snapshot(conn, test_mode=test_mode)
    except psycopg.Error as exc:
        raise StatusReadError(f"status read failed: {type(exc).__name__}") from exc
    return build_status(snapshot, stale_after_s=stale_after_s)


async def _probe_async(pool: AsyncConnectionPool) -> bool:
    async with pool.connection() as conn, conn.transaction():
        await conn.execute(_TIMEOUT_SQL)
        cur = await conn.execute(_PROBE_SQL)
        await cur.fetchone()
    return True


async def probe_async(pool: AsyncConnectionPool | None) -> bool:
    """``SELECT 1`` on the pool answering within 2 s (pool wait included)."""
    if pool is None:
        return False
    try:
        return await asyncio.wait_for(_probe_async(pool), DB_PROBE_TIMEOUT_S)
    except (TimeoutError, psycopg.Error, PoolTimeout, OSError):
        return False


async def read_snapshot_async(pool: AsyncConnectionPool, *, test_mode: bool) -> Snapshot:
    """Asyncio form of :func:`read_snapshot`, on a pooled connection."""
    async with pool.connection() as conn, conn.transaction():
        await conn.execute(_READ_ONLY_SQL)
        await conn.execute(_TIMEOUT_SQL)
        cur = await conn.execute(_snapshot_query(test_mode), (TENANT_ZERO_ID,))
        row = await cur.fetchone()
        cur = await conn.execute(_SETTINGS_SQL)
        settings_rows = await cur.fetchall()
    return _snapshot_from(row, settings_rows)


async def collect_async(
    pool: AsyncConnectionPool | None, *, test_mode: bool, stale_after_s: int
) -> dict[str, Any]:
    """Asyncio form of :func:`collect` (the operator's ``GET /api/v1/status``)."""
    if not await probe_async(pool):
        return unreachable_status()
    assert pool is not None
    try:
        snapshot = await read_snapshot_async(pool, test_mode=test_mode)
    except psycopg.Error as exc:
        raise StatusReadError(f"status read failed: {type(exc).__name__}") from exc
    return build_status(snapshot, stale_after_s=stale_after_s)


async def livez_async(pool: AsyncConnectionPool | None) -> bool:
    """5.8.2 ``/livez``: the process answers and ``SELECT 1`` returns within 2 s."""
    return await probe_async(pool)


async def healthz_async(
    pool: AsyncConnectionPool | None, *, test_mode: bool, uptime_s: float
) -> bool:
    """5.8.2 ``/healthz``: ``True`` for ``ok``, ``False`` for ``degraded``."""
    if not await probe_async(pool):
        return False
    assert pool is not None
    try:
        snapshot = await asyncio.wait_for(
            read_snapshot_async(pool, test_mode=test_mode), DB_PROBE_TIMEOUT_S
        )
    except (TimeoutError, psycopg.Error, PoolTimeout, OSError):
        return False
    return not degraded_reasons(snapshot, uptime_s=uptime_s)
