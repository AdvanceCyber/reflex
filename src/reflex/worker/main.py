"""``reflex-worker``: the worker process model (spec 3.5, 4.5) [REQ-EXP-003, REQ-EXP-004,
REQ-TG-002, REQ-OPS-001, REQ-OPS-010, CISO N-07].

Startup, in this order; nothing polls or dispatches before step 5:

1. Load configuration and secrets; any configuration error (a production
   ``REFLEX_TEST_AGENT_ID``, a missing or malformed ``REFLEX_TEST_AGENT_NAME``,
   a key ring that does not parse) logs ``config_error`` and exits 78.
2. Open the two dedicated lock connections (they never run application
   queries) and try ``pg_try_advisory_lock(LOCK_SCHEDULER)`` every 5 s; until it
   is held the process is a standby that writes only its heartbeat.
3. The startup sweep (:mod:`reflex.services.sweep`).
4. The Telegram startup checks of 6.2 (:class:`reflex.telegram.poller.TelegramSubsystem`).
5. Take ``LOCK_TELEGRAM_POLLER`` on the second lock connection, then start the
   duties: scheduler tick, daily jobs, heartbeat and the 12.5.1 integrity
   listener (``LISTEN reflex_integrity`` on a third dedicated connection),
   plus the duties of later work packages through ``extra_duties`` (the
   dispatcher of WP-14 with its ``LISTEN reflex_dispatch`` and 1 s poll; the
   poller and outbox sender of WP-17; enrichment of WP-12).

Every 5 s both lock connections answer a ``SELECT 1`` probe within 5 s, in
standby and active mode alike; a failed probe (or a duty that dies) stops all
duties and the process exits 1, so Docker restarts it and the lock is
re-acquired from scratch (3.5). SIGTERM and SIGINT stop it cleanly (exit 0).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import signal
import sys
from collections.abc import Awaitable, Callable, Sequence
from typing import Final

import psycopg
from psycopg import sql

from reflex import logs
from reflex.config import (
    RuntimePaths,
    Settings,
    load_or_exit,
    load_runtime_paths,
    load_settings,
    load_worker_secrets,
)
from reflex.constants import (
    CHANNEL_INTEGRITY,
    LOCK_PROBE_TIMEOUT_S,
    LOCK_RETRY_INTERVAL_S,
    LOCK_SCHEDULER,
    LOCK_TELEGRAM_POLLER,
)
from reflex.db.pool import connect_async, open_async_pool
from reflex.services import enrichment
from reflex.services.sweep import SweepItem, production_items, run_startup_sweep
from reflex.telegram.poller import TelegramSubsystem
from reflex.worker import dispatcher
from reflex.worker.daily import DailyJobs
from reflex.worker.heartbeat import Heartbeat, touch
from reflex.worker.scheduler import Scheduler, Step, WorkerContext, production_steps

log = logging.getLogger("reflex.worker")

SERVICE_NAME: Final = "reflex-worker"
EX_OK: Final = 0
EX_LOST_LOCK: Final = 1  # a lock connection failed its probe, or a duty died

_TRY_LOCK_SQL: Final = "SELECT pg_try_advisory_lock(%s::bigint)"
_PROBE_SQL: Final = "SELECT 1"

Duty = Callable[[WorkerContext, asyncio.Event], Awaitable[None]]


class LockLost(RuntimeError):
    """A dedicated lock connection failed its probe."""


class LockConnection:
    """A dedicated connection that holds one session advisory lock and nothing else (3.5)."""

    def __init__(self, conn: psycopg.AsyncConnection, key: int, name: str) -> None:
        self.conn = conn
        self.key = key
        self.name = name
        self.held = False

    @classmethod
    async def open(cls, settings: Settings, password: str, key: int, name: str
                   ) -> LockConnection:
        conn = await connect_async(settings, password=password,
                                   application_name=f"reflex-worker-{name}", autocommit=True)
        return cls(conn, key, name)

    async def try_acquire(self) -> bool:
        cur = await self.conn.execute(_TRY_LOCK_SQL, (self.key,))
        self.held = bool((await cur.fetchone())[0])
        return self.held

    async def probe(self, timeout: float = LOCK_PROBE_TIMEOUT_S) -> bool:
        async def _select() -> None:
            cur = await self.conn.execute(_PROBE_SQL)
            await cur.fetchone()

        try:
            await asyncio.wait_for(_select(), timeout)
        except (TimeoutError, psycopg.Error, OSError):
            return False
        return True

    async def close(self) -> None:
        with contextlib.suppress(psycopg.Error, OSError):
            await self.conn.close()


LISTEN_POLL_S: Final = 1.0  # how often the listener re-checks ``stop`` between notifications


async def integrity_listener(ctx: WorkerContext, stop: asyncio.Event, *, password: str) -> None:
    """``LISTEN reflex_integrity``: another process saw ``LedgerAppendError`` (12.5.1 step 2)."""
    conn = await connect_async(ctx.settings, password=password,
                               application_name="reflex-worker-listen", autocommit=True)
    try:
        await conn.execute(sql.SQL("LISTEN {}").format(sql.Identifier(CHANNEL_INTEGRITY)))
        with logs.task("integrity_listener"):
            while not stop.is_set():
                async for note in conn.notifies(timeout=LISTEN_POLL_S):
                    try:
                        payload = json.loads(note.payload)
                    except ValueError:
                        payload = None
                    if not isinstance(payload, dict):
                        payload = {}
                    context = str(payload.get("context") or "unknown")[:64]
                    await ctx.append_failed(payload.get("sqlstate"), f"notify:{context}")
    finally:
        with contextlib.suppress(psycopg.Error, OSError):
            await conn.close()


class Worker:
    """One worker process: standby until ``LOCK_SCHEDULER`` is held, then the duties."""

    def __init__(
        self,
        settings: Settings,
        paths: RuntimePaths,
        *,
        password: str,
        tick_steps: dict[str, Step] | None = None,
        sweep_items: dict[str, SweepItem] | None = None,
        startup_checks: Sequence[Callable[[WorkerContext], Awaitable[None]]] = (),
        extra_duties: Sequence[tuple[str, Duty]] = (),
        lock_retry_s: float = LOCK_RETRY_INTERVAL_S,
        probe_interval_s: float = LOCK_RETRY_INTERVAL_S,
        tick_s: float | None = None,
        pool_max_size: int = 8,
    ) -> None:
        self.settings = settings
        self.paths = paths
        self.password = password
        self.tick_steps = tick_steps
        self.sweep_items = sweep_items
        self.startup_checks = tuple(startup_checks)
        self.extra_duties = tuple(extra_duties)
        self.lock_retry_s = lock_retry_s
        self.probe_interval_s = probe_interval_s
        self.tick_s = tick_s
        self.pool_max_size = pool_max_size
        self.active = asyncio.Event()  # set once LOCK_SCHEDULER is held (tests observe it)
        self.ctx: WorkerContext | None = None
        self.locks: list[LockConnection] = []

    async def _probe_all(self) -> None:
        for lock in self.locks:
            if not await lock.probe():
                logs.log_event(log, "lock_connection_lost", logging.CRITICAL, lock=lock.name)
                raise LockLost(lock.name)

    async def _wait(self, stop: asyncio.Event, seconds: float) -> bool:
        """Sleep up to ``seconds``; ``True`` if ``stop`` was set."""
        try:
            await asyncio.wait_for(stop.wait(), seconds)
        except TimeoutError:
            return False
        return True

    async def _acquire(self, lock: LockConnection, stop: asyncio.Event, *, beat: bool) -> bool:
        """Retry ``pg_try_advisory_lock`` every ``lock_retry_s``; ``False`` if stopped first."""
        while True:
            await self._probe_all()
            if await lock.try_acquire():
                logs.log_event(log, "lock_acquired", logging.INFO, lock=lock.name)
                return True
            if beat:
                touch(self.paths.heartbeat_file)
            if await self._wait(stop, self.lock_retry_s):
                return False

    async def _monitor(self, stop: asyncio.Event) -> None:
        while not await self._wait(stop, self.probe_interval_s):
            await self._probe_all()

    async def run(self, stop: asyncio.Event) -> int:
        pool = await open_async_pool(self.settings, password=self.password, name=SERVICE_NAME,
                                     max_size=self.pool_max_size)
        try:
            self.locks = [
                await LockConnection.open(self.settings, self.password, LOCK_SCHEDULER,
                                          "scheduler"),
                await LockConnection.open(self.settings, self.password, LOCK_TELEGRAM_POLLER,
                                          "poller"),
            ]
            ctx = self.ctx = WorkerContext(settings=self.settings, pool=pool, paths=self.paths)
            return await self._run(ctx, stop)
        except LockLost:
            return EX_LOST_LOCK
        finally:
            for lock in self.locks:
                await lock.close()
            await pool.close()

    async def _run(self, ctx: WorkerContext, stop: asyncio.Event) -> int:
        scheduler_lock, poller_lock = self.locks
        logs.log_event(log, "worker_standby", logging.INFO, boot_id=ctx.boot_id)
        if not await self._acquire(scheduler_lock, stop, beat=True):  # step 2
            return EX_OK
        self.active.set()
        await run_startup_sweep(ctx, self.sweep_items)  # step 3
        for check in self.startup_checks:  # step 4 (WP-17)
            await check(ctx)
        if not await self._acquire(poller_lock, stop, beat=False):  # step 5
            return EX_OK
        scheduler = Scheduler(ctx, self.tick_steps) if self.tick_s is None \
            else Scheduler(ctx, self.tick_steps, interval=self.tick_s)
        duties: list[tuple[str, Awaitable[None]]] = [
            ("scheduler", scheduler.run(stop)),
            ("daily_jobs", DailyJobs(ctx).run(stop)),
            ("heartbeat", Heartbeat(self.paths.heartbeat_file, alive=ctx.ticking).run(stop)),
            ("integrity_listener", integrity_listener(ctx, stop, password=self.password)),
            ("lock_monitor", self._monitor(stop)),
        ]
        duties += [(name, duty(ctx, stop)) for name, duty in self.extra_duties]
        logs.log_event(log, "worker_active", logging.INFO, duties=",".join(n for n, _ in duties))
        tasks = {asyncio.ensure_future(coro): name for name, coro in duties}
        stopper = asyncio.ensure_future(stop.wait())
        try:
            done, _ = await asyncio.wait({*tasks, stopper}, return_when=asyncio.FIRST_COMPLETED)
            if stopper in done:
                return EX_OK
            for task in done:
                exc = task.exception()
                logs.log_event(log, "duty_stopped", logging.CRITICAL, duty=tasks[task],
                               error=type(exc).__name__ if exc else "returned")
            return EX_LOST_LOCK
        finally:
            stop.set()
            stopper.cancel()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, stopper, return_exceptions=True)


def main(argv: Sequence[str] | None = None) -> int:
    """Console script ``reflex-worker``."""
    logs.configure(SERVICE_NAME)
    settings = load_or_exit(load_settings)
    secrets = load_or_exit(load_worker_secrets, settings)
    paths = load_or_exit(load_runtime_paths)
    telegram = TelegramSubsystem(secrets.telegram_bot_token, secrets.rollback_ring,
                                 password=secrets.db_app_password)
    worker = Worker(
        settings, paths, password=secrets.db_app_password,
        tick_steps=production_steps(), sweep_items=production_items(),
        startup_checks=[telegram.startup],
        extra_duties=[
            ("telegram_poller", telegram.poller_duty),
            ("telegram_outbox", telegram.outbox_duty),
            ("dispatcher", dispatcher.make_duty(secrets, password=secrets.db_app_password)),
            ("enrichment", enrichment.make_duty(
                secrets.abuseipdb_api_key, secrets.greynoise_api_key,
                password=secrets.db_app_password)),
        ],
    )

    async def _main() -> int:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)
        return await worker.run(stop)

    try:
        return asyncio.run(_main())
    except (psycopg.OperationalError, OSError) as exc:
        logs.log_event(log, "worker_db_unreachable", logging.CRITICAL, error=type(exc).__name__)
        return EX_LOST_LOCK


if __name__ == "__main__":
    sys.exit(main())
