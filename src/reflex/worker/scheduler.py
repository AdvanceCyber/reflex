"""Scheduler tick of the active worker (spec 4.5, 4.3, 10.5, 12.3, 12.4, 12.5.1)
[REQ-EXP-001, REQ-EXP-004, REQ-INTAKE-007, REQ-INTAKE-009, REQ-OPS-004, REQ-OPS-010,
REQ-CISO-033].

Every 5 s, so "at least every 10 s" holds with margin, the tick runs its
steps in the spec 4.5 order (:data:`TICK_ORDER`), each in its own
transaction(s), then writes ``settings.scheduler_last_tick_at`` (a JSON
timestamp string, the shape :mod:`reflex.services.status` reads) and touches
the heartbeat. A failing step is logged (``tick_step_failed``) and does not
stop the steps after it; a ledger append failure takes the 12.5.1 path
(:meth:`WorkerContext.append_failed`) and the transition stays due for the
next tick.

Steps provided here (WP-10): ``expire_approvals`` (T4),
``close_idle_incidents``, ``intake_stale``, ``clock_sanity`` and
``backup_status``. The other names of :data:`TICK_ORDER` are the steps of
later work packages (test-agent gate and revalidation WP-12, dispatch sweep
and callback timeouts WP-14 and WP-15, block expiry and rollback timeouts
WP-16); they join through the ``steps`` mapping of :class:`Scheduler`, which
keeps the order fixed whatever the mapping's order is. None of the rollback
steps reads the kill switch: a failed test-agent gate or ledger verify stops
acts only, never unblocks (12.5, 12.9).
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final

import psycopg
from psycopg import sql
from psycopg_pool import AsyncConnectionPool

from reflex import logs
from reflex.config import RuntimePaths, Settings
from reflex.constants import (
    ACTOR_SCHEDULER,
    BACKUP_NOTICE_INTERVAL_S,
    BACKUP_STALE_S,
    HEARTBEAT_ACTIVE_MAX_TICK_AGE_S,
    SCHEDULER_TICK_S,
    TENANT_ZERO_ID,
)
from reflex.ledger.canonical import format_timestamp
from reflex.ledger.verify import record_append_failure_async
from reflex.services import (
    callback,
    dispatch,
    expiry,
    incidents,
    revalidation,
    rollback,
    test_agent_gate,
)
from reflex.services.clock import (
    ClockSanity,
    classify_skew,
    clock_sql,
    engage_clock_step_async,
    format_skew,
    now_sql,
    record_clock_last_async,
)
from reflex.services.status import last_backup, parse_timestamp
from reflex.worker.heartbeat import touch

log = logging.getLogger("reflex.scheduler")

TICK_ORDER: Final = (
    "test_agent_gate",       # 12.9, first so a mismatch is in force before revalidation (WP-12)
    "expire_approvals",      # T4
    "callback_timeouts",     # T9 and T16 (WP-15, WP-16)
    "dispatch_sweep",        # T6 stale approvals and T10, REQ-DSP-008 (WP-14)
    "block_expiry",          # T12 (WP-16)
    "revalidation",          # T3r (WP-12)
    "close_idle_incidents",  # REQ-INTAKE-009
    "intake_stale",          # REQ-INTAKE-007
    "clock_sanity",          # REQ-CISO-033
    "backup_status",         # REQ-OPS-004
)

INTAKE_STALE_NOTICE: Final = (
    "Reflex notice: no alert received for {duration}. Check custom-reflex on the Wazuh manager."
)
BACKUP_NOTICE: Final = "Reflex notice: backup older than 26 h or last run failed ({reason})."
_NOTICE_SQL: Final = (
    "INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id, desired_text, priority)"
    " VALUES (%s, 'notice', %s, %s, 2)"
)
_PUT_SQL: Final = (
    "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
    " VALUES (NULL, %s, %s::jsonb, %s)"
    " ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value,"
    " updated_at = now(), updated_by = EXCLUDED.updated_by"
)
_GET_SQL: Final = "SELECT value FROM reflex.settings WHERE tenant_id IS NULL AND key = %s"
_LOCK_SETTING_SQL: Final = _GET_SQL + " FOR UPDATE"
_TENANT_CREATED_SQL: Final = "SELECT created_at FROM reflex.tenants WHERE id = %s"

Step = Callable[["WorkerContext"], Awaitable[None]]


@dataclass
class WorkerContext:
    """What every worker duty shares: settings, the pool, paths and per-process state."""

    settings: Settings
    pool: AsyncConnectionPool
    paths: RuntimePaths
    boot_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    mono: Callable[[], float] = time.monotonic
    tenant_id: str = TENANT_ZERO_ID
    clock: ClockSanity | None = None
    last_tick_mono: float | None = None

    def __post_init__(self) -> None:
        if self.clock is None:
            self.clock = ClockSanity(self.boot_id)

    @property
    def test_mode(self) -> bool:
        return self.settings.test_mode

    @property
    def chat_id(self) -> int:
        return self.settings.approval_chat_id

    def ticking(self) -> bool:
        """The last tick finished within 30 s (the active worker's heartbeat condition)."""
        last = self.last_tick_mono
        return last is not None and self.mono() - last <= HEARTBEAT_ACTIVE_MAX_TICK_AGE_S

    async def append_failed(self, sqlstate: str | None, context: str) -> None:
        """12.5.1 step 2: the 12.5 steps 1 to 3 in a separate transaction, no ledger entry."""
        logs.log_event(log, "ledger_append_failed", logging.ERROR, sqlstate=sqlstate or "",
                       context=context)
        try:
            async with self.pool.connection() as conn, conn.transaction():
                written = await record_append_failure_async(
                    conn, sqlstate, chat_id=self.chat_id, tenant_id=self.tenant_id)
        except psycopg.Error as exc:
            logs.log_event(log, "integrity_flag_failed", logging.ERROR,
                           error=type(exc).__name__, sqlstate=getattr(exc, "sqlstate", "") or "")
            return
        if written:
            logs.log_event(log, "ledger_integrity_failed", logging.ERROR,
                           trigger="append_failure", sqlstate=sqlstate or "")


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------
def format_duration(seconds: float) -> str:
    """Spec 6.6 durations: ``<h>h <mm>m``, or ``<m>m <ss>s`` below one hour."""
    total = max(0, int(seconds))
    hours, rest = divmod(total, 3600)
    if hours:
        return f"{hours}h {rest // 60:02d}m"
    return f"{rest // 60}m {rest % 60:02d}s"


async def _get_setting(conn: psycopg.AsyncConnection, key: str, *, lock: bool = False) -> Any:
    cur = await conn.execute(_LOCK_SETTING_SQL if lock else _GET_SQL, (key,))
    row = await cur.fetchone()
    return None if row is None else row[0]


async def _put_setting(conn: psycopg.AsyncConnection, key: str, value: Any,
                       updated_by: str = ACTOR_SCHEDULER) -> None:
    await conn.execute(_PUT_SQL, (key, json.dumps(value), updated_by))


async def _now(conn: psycopg.AsyncConnection, test_mode: bool) -> dt.datetime:
    cur = await conn.execute(sql.SQL("SELECT {}").format(now_sql(test_mode)))
    return (await cur.fetchone())[0]


async def queue_notice(conn: psycopg.AsyncConnection, ctx: WorkerContext, text: str) -> None:
    """One 6.7 notice row (kind ``notice``, priority 2) in the caller's transaction."""
    await conn.execute(_NOTICE_SQL, (ctx.tenant_id, ctx.chat_id, text))


# --------------------------------------------------------------------------
# WP-10 steps
# --------------------------------------------------------------------------
async def step_expire_approvals(ctx: WorkerContext) -> None:
    """T4 for every approval at or past its deadline [REQ-EXP-001]."""
    outcome = await expiry.expire_due_approvals(ctx.pool, test_mode=ctx.test_mode)
    if outcome.append_failures:
        await ctx.append_failed(outcome.append_failures[0][1], "T4")


async def step_close_idle_incidents(ctx: WorkerContext) -> None:
    """Incidents idle 24 h with no live run → ``closed`` [REQ-INTAKE-009]."""
    _closed, failures = await incidents.close_idle_incidents(ctx.pool, test_mode=ctx.test_mode)
    if failures:
        await ctx.append_failed(failures[0][1], "incident_closed")


def _stale_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT {now}, (SELECT max(received_at) FROM reflex.alerts),"
        " (SELECT created_at FROM reflex.tenants WHERE id = %s)"
    ).format(now=now_sql(test_mode))


async def step_intake_stale(ctx: WorkerContext) -> None:
    """One notice per stale period (``settings.intake_stale_notified_at``) [REQ-INTAKE-007].

    A period starts when ``now − last alert`` passes ``REFLEX_INTAKE_STALE_AFTER_S``
    (from tenant zero's ``created_at`` while no alert exists) and ends with the
    next accepted alert, so a notice older than the newest alert belongs to an
    earlier period.
    """
    async with ctx.pool.connection() as conn, conn.transaction():
        cur = await conn.execute(_stale_sql(ctx.test_mode), (ctx.tenant_id,))
        now, last_alert, created = await cur.fetchone()
        since = last_alert or created
        if since is None or (now - since).total_seconds() <= ctx.settings.intake_stale_after_s:
            return
        notified = parse_timestamp(await _get_setting(conn, "intake_stale_notified_at",
                                                      lock=True))
        if notified is not None and (last_alert is None or notified >= last_alert):
            return
        await queue_notice(conn, ctx, INTAKE_STALE_NOTICE.format(
            duration=format_duration((now - since).total_seconds())))
        await _put_setting(conn, "intake_stale_notified_at", format_timestamp(now))
    logs.log_event(log, "intake_stale_notice", logging.WARNING)


async def step_clock_sanity(ctx: WorkerContext) -> None:
    """Database-versus-monotonic step detection (10.5) [REQ-CISO-033]."""
    assert ctx.clock is not None
    async with ctx.pool.connection() as conn, conn.transaction():
        cur = await conn.execute(sql.SQL("SELECT {}").format(clock_sql(ctx.test_mode)))
        db_time = (await cur.fetchone())[0]
        skew = ctx.clock.observe(db_time, ctx.mono())
        await record_clock_last_async(conn, ctx.clock.clock_last_value(db_time),
                                      updated_by=ACTOR_SCHEDULER)
        if skew is None or classify_skew(skew) is None:
            return
        engaged = await engage_clock_step_async(conn, skew, chat_id=ctx.chat_id,
                                                tenant_id=ctx.tenant_id)
    logs.log_event(log, "clock_step", logging.ERROR, skew_s=format_skew(skew),
                   switch_engaged=str(engaged).lower())


def read_backup_status(path) -> dict | None:
    """The 12.3 status file as a dict, or ``None`` when absent or unreadable."""
    try:
        with open(path, encoding="utf-8") as fh:
            value = json.load(fh)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        logs.log_event(log, "backup_status_unreadable", logging.WARNING,
                       error=type(exc).__name__)
        return None
    return value if isinstance(value, dict) else None


def backup_problem(settings_value: Any, now: dt.datetime,
                   tenant_created: dt.datetime | None) -> str | None:
    """The notice reason when the last run failed or the last success is older than 26 h."""
    ok, finished = last_backup({"last_backup": settings_value})
    if ok is False:
        error = settings_value.get("error") if isinstance(settings_value, Mapping) else None
        return "last run failed" + (f": {str(error)[:120]}" if error else "")
    since = finished if ok else tenant_created
    if since is None:
        return "no backup recorded"
    if (now - since).total_seconds() > BACKUP_STALE_S:
        return "no successful backup since " + format_timestamp(since) if ok \
            else "no backup since startup"
    return None


async def step_backup_status(ctx: WorkerContext) -> None:
    """Copy the status file into ``settings.last_backup``; notice at most once per 24 h."""
    status = read_backup_status(ctx.paths.worker_backup_status_file)
    async with ctx.pool.connection() as conn, conn.transaction():
        current = await _get_setting(conn, "last_backup", lock=True)
        if status is not None and status != current:
            await _put_setting(conn, "last_backup", status)
            current = status
        now = await _now(conn, ctx.test_mode)
        cur = await conn.execute(_TENANT_CREATED_SQL, (ctx.tenant_id,))
        row = await cur.fetchone()
        reason = backup_problem(current, now, None if row is None else row[0])
        if reason is None:
            return
        last = parse_timestamp(await _get_setting(conn, "backup_notice_last_at", lock=True))
        if last is not None and (now - last).total_seconds() < BACKUP_NOTICE_INTERVAL_S:
            return
        await queue_notice(conn, ctx, BACKUP_NOTICE.format(reason=reason))
        await _put_setting(conn, "backup_notice_last_at", format_timestamp(now))
    logs.log_event(log, "backup_notice", logging.WARNING, reason=reason)


# --------------------------------------------------------------------------
# WP-12 steps
# --------------------------------------------------------------------------
async def step_test_agent_gate(ctx: WorkerContext) -> None:
    """12.9 engage, first in every tick, so a mismatch is in force before revalidation."""
    await test_agent_gate.gate_step(ctx)


async def step_revalidation(ctx: WorkerContext) -> None:
    """T3r for every pending proposal that fails revalidation (10.3) [REQ-CISO-004]."""
    outcome = await revalidation.revalidate_pending(ctx.pool, ctx.settings,
                                                    test_mode=ctx.test_mode)
    if outcome.append_failures:
        await ctx.append_failed(outcome.append_failures[0][1], "T3r")


def wp12_steps() -> dict[str, Step]:
    """The tick steps of WP-12."""
    return {"test_agent_gate": step_test_agent_gate, "revalidation": step_revalidation}


# --------------------------------------------------------------------------
# WP-14 steps
# --------------------------------------------------------------------------
async def step_dispatch_sweep(ctx: WorkerContext) -> None:
    """REQ-DSP-008 on every tick: T6 stale approvals and T10 unclaimed expired nonces."""
    outcome = await dispatch.sweep(ctx.pool, chat_id=ctx.chat_id, test_mode=ctx.test_mode)
    if outcome.append_failures:
        await ctx.append_failed(outcome.append_failures[0][1], "dispatch_sweep")


def wp14_steps() -> dict[str, Step]:
    """The tick steps of WP-14."""
    return {"dispatch_sweep": step_dispatch_sweep}


# --------------------------------------------------------------------------
# WP-15 steps
# --------------------------------------------------------------------------
async def step_callback_timeouts(ctx: WorkerContext) -> None:
    """T9 on every tick: a claimed act with no callback 180 s after the claim [REQ-CB-002]."""
    outcome = await callback.callback_timeouts(ctx.pool, chat_id=ctx.chat_id,
                                               test_mode=ctx.test_mode)
    if outcome.append_failures:
        await ctx.append_failed(outcome.append_failures[0][1], "T9")


def wp15_steps() -> dict[str, Step]:
    """The tick steps of WP-15 (the rollback half of ``callback_timeouts`` is WP-16)."""
    return {"callback_timeouts": step_callback_timeouts}


# --------------------------------------------------------------------------
# WP-16 steps
# --------------------------------------------------------------------------
async def step_callback_and_rollback_timeouts(ctx: WorkerContext) -> None:
    """T9 (act) and T16/T17 (rollback, 180 s after the rollback claim or, if never
    claimed, after the rollback nonce was issued) [REQ-CB-002, REQ-RB-005]."""
    await step_callback_timeouts(ctx)
    outcome = await rollback.rollback_timeouts(ctx.pool, chat_id=ctx.chat_id,
                                               test_mode=ctx.test_mode)
    if outcome.append_failures:
        await ctx.append_failed(outcome.append_failures[0][1], "T16")


async def step_block_expiry(ctx: WorkerContext) -> None:
    """T12 at ``block_expires_at``, actor ``system:block_expiry`` [REQ-RB-002, REQ-RB-007]."""
    outcome = await rollback.block_expiries(ctx.pool, test_mode=ctx.test_mode)
    if outcome.append_failures:
        await ctx.append_failed(outcome.append_failures[0][1], "T12")


def wp16_steps() -> dict[str, Step]:
    """The tick steps of WP-16 (``callback_timeouts`` now covers T9 and T16/T17)."""
    return {"callback_timeouts": step_callback_and_rollback_timeouts,
            "block_expiry": step_block_expiry}


def production_steps() -> dict[str, Step]:
    """Every tick step built so far; ``reflex-worker`` runs these (order: TICK_ORDER)."""
    return {**wp10_steps(), **wp12_steps(), **wp14_steps(), **wp15_steps(), **wp16_steps()}


def wp10_steps() -> dict[str, Step]:
    """The tick steps this work package provides."""
    return {
        "expire_approvals": step_expire_approvals,
        "close_idle_incidents": step_close_idle_incidents,
        "intake_stale": step_intake_stale,
        "clock_sanity": step_clock_sanity,
        "backup_status": step_backup_status,
    }


# --------------------------------------------------------------------------
# The scheduler
# --------------------------------------------------------------------------
@dataclass
class TickResult:
    ran: list[str]
    failed: list[str]
    at: dt.datetime | None


class Scheduler:
    """Runs the tick every ``interval`` seconds (5 s) under the worker's ``LOCK_SCHEDULER``."""

    def __init__(self, ctx: WorkerContext, steps: Mapping[str, Step] | None = None, *,
                 interval: float = SCHEDULER_TICK_S) -> None:
        steps = dict(wp10_steps() if steps is None else steps)
        unknown = set(steps) - set(TICK_ORDER)
        if unknown:
            raise ValueError(f"unknown tick step(s): {sorted(unknown)}")
        self.ctx = ctx
        self.steps = [(name, steps[name]) for name in TICK_ORDER if name in steps]
        self.interval = interval

    async def tick(self) -> TickResult:
        ran: list[str] = []
        failed: list[str] = []
        for name, step in self.steps:
            try:
                await step(self.ctx)
                ran.append(name)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # one failing step never stops the others (4.5)
                failed.append(name)
                logs.log_event(log, "tick_step_failed", logging.ERROR, step=name,
                               error=type(exc).__name__,
                               sqlstate=getattr(exc, "sqlstate", None) or "")
        at = None
        try:
            async with self.ctx.pool.connection() as conn, conn.transaction():
                at = await _now(conn, self.ctx.test_mode)
                await _put_setting(conn, "scheduler_last_tick_at", format_timestamp(at))
        except psycopg.Error as exc:
            failed.append("scheduler_last_tick_at")
            logs.log_event(log, "tick_step_failed", logging.ERROR,
                           step="scheduler_last_tick_at", error=type(exc).__name__)
        else:
            self.ctx.last_tick_mono = self.ctx.mono()
            touch(self.ctx.paths.heartbeat_file)
        return TickResult(ran=ran, failed=failed, at=at)

    async def run(self, stop: asyncio.Event) -> None:
        with logs.task("scheduler"):
            loop = asyncio.get_running_loop()
            next_at = loop.time()
            while not stop.is_set():
                await self.tick()
                next_at = max(next_at + self.interval, loop.time())
                try:
                    await asyncio.wait_for(stop.wait(), max(0.0, next_at - loop.time()))
                except TimeoutError:
                    pass
