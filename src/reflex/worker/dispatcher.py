"""The dispatcher duty of the active worker (spec 4.4, 4.5 step 5) [REQ-DSP-001,
REQ-DSP-004, REQ-DSP-005, REQ-PERF-002].

``LISTEN reflex_dispatch`` on a dedicated connection (the T2 transaction of
:func:`reflex.services.decisions.decide` sends ``NOTIFY reflex_dispatch`` at
commit) plus a 1 s poll of ``approved`` runs, so an approval is picked up at
once and never later than the next poll: the mechanism behind "accepted
approve → first dispatch attempt ≤ 5 s" `[REQ-PERF-002]`. The poll also makes
a ``reflex dispatch disable`` take effect within 5 s, because every T5/T6
transaction re-reads the kill switch `[REQ-DSP-005]`.

Each approved run gets one task: it waits for one of the 4 delivery slots,
then runs the T5/T6 transaction (:func:`reflex.services.dispatch.prepare_act`)
and, after a committed T5, the delivery of 4.4. Taking the slot before T5
keeps a queued run from losing token lifetime while it waits. A run already
handled by a task in this process is not picked up again; the run-row lock
and the ``approved`` re-check inside T5 make a second worker harmless too.

A ledger append failure takes the 12.5.1 path (``ctx.append_failed``). Any
other failure of one run is logged and the run is left as committed: an
``approved`` run is retried at the next poll (and blocked as a stale approval
after 60 s), a ``dispatched`` one is settled by the delivery end check or the
DSP-008 sweep.

The same poll picks up every ``rollback_pending`` run whose
``rollback_next_attempt_at`` has passed (T12, T13 and T16 also ``NOTIFY``), at
startup and on every poll `[REQ-RB-005, critic N-L8]`: the T14 transaction
(:func:`reflex.services.rollback.prepare_rollback`), then the same 4.4 delivery,
ending in T16/T17 when it ends unclaimed. Rollbacks never read the kill switch
`[REQ-DSP-005]`. A rollback that cannot be signed (for example a rollback kid
removed from the ring too early, 5.3.4) is logged as an error and stays due.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any, Final

import httpx
import psycopg
from psycopg import sql

from reflex import logs
from reflex.config import WorkerSecrets
from reflex.constants import CHANNEL_DISPATCH, DISPATCH_CONCURRENCY, DISPATCH_POLL_INTERVAL_S
from reflex.crypto.keyring import KeyRing
from reflex.db.pool import connect_async
from reflex.ledger.append import LedgerAppendError
from reflex.services import dispatch, rollback
from reflex.services.dispatch import Blocked, DispatchError, Prepared

log = logging.getLogger("reflex.dispatcher")

SCAN_BATCH: Final = 50
_APPROVED_SQL: Final = (
    "SELECT r.id FROM reflex.runs r JOIN reflex.approvals a ON a.run_id = r.id"
    " WHERE r.state = 'approved' ORDER BY a.decided_at, r.id LIMIT %s"
)


class Dispatcher:
    """The worker duty: wake on NOTIFY or every second, dispatch approved runs."""

    def __init__(
        self,
        dispatch_key: bytes,
        rollback_ring: KeyRing,
        *,
        password: str,
        client_factory: Callable[[], httpx.AsyncClient] = dispatch.new_client,
        sleep: dispatch.Sleep = asyncio.sleep,
        clock: Callable[[], float] = time.monotonic,
        poll_interval: float = DISPATCH_POLL_INTERVAL_S,
        concurrency: int = DISPATCH_CONCURRENCY,
    ) -> None:
        self._key = dispatch_key
        self._ring = rollback_ring
        self._password = password
        self._client_factory = client_factory
        self._sleep = sleep
        self._clock = clock
        self.poll_interval = poll_interval
        self.concurrency = concurrency
        self._slots = asyncio.Semaphore(concurrency)
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._client: httpx.AsyncClient | None = None
        self.wakeups = 0  # NOTIFY deliveries seen (tests observe the LISTEN path)

    def __repr__(self) -> str:
        return f"Dispatcher(concurrency={self.concurrency}, in_flight={len(self._tasks)})"

    # -- one run ---------------------------------------------------------------
    async def _handle(self, ctx: Any, run_id: str) -> None:
        assert self._client is not None
        async with self._slots:
            try:
                async with ctx.pool.connection() as conn, conn.transaction():
                    prepared = await dispatch.prepare_act(
                        conn, run_id, dispatch_key=self._key, rollback_ring=self._ring,
                        base_url=ctx.settings.engine_base_url, chat_id=ctx.chat_id,
                        test_mode=ctx.test_mode)
            except DispatchError as exc:
                logs.log_event(log, "dispatch_invalid_action", logging.ERROR, run_id=run_id,
                               error=str(exc)[:200])
                return
            except LedgerAppendError as exc:
                await ctx.append_failed(exc.sqlstate, "T5")
                return
            if isinstance(prepared, Blocked):
                logs.log_event(log, "dispatch_blocked", logging.WARNING, run_id=run_id,
                               reason=prepared.reason)
                return
            if not isinstance(prepared, Prepared):
                return
            logs.log_event(log, "dispatch_started", logging.INFO, run_id=run_id,
                           nonce_id=prepared.nonce_id)
            outcome = await dispatch.deliver(ctx.pool, self._client, prepared,
                                             chat_id=ctx.chat_id, sleep=self._sleep,
                                             clock=self._clock)
            if outcome.append_failures:
                await ctx.append_failed(outcome.append_failures[0], "dispatch")

    async def _handle_rollback(self, ctx: Any, run_id: str) -> None:
        """T14, then the 4.4 delivery; T16/T17 when it ends unclaimed."""
        assert self._client is not None
        async with self._slots:
            try:
                async with ctx.pool.connection() as conn, conn.transaction():
                    prepared = await rollback.prepare_rollback(
                        conn, run_id, dispatch_key=self._key, rollback_ring=self._ring,
                        base_url=ctx.settings.engine_base_url, test_mode=ctx.test_mode)
            except DispatchError as exc:
                logs.log_event(log, "rollback_dispatch_invalid", logging.ERROR, run_id=run_id,
                               error=str(exc)[:200])
                return
            except LedgerAppendError as exc:
                await ctx.append_failed(exc.sqlstate, "T14")
                return
            if prepared is None:
                return
            logs.log_event(log, "rollback_dispatch_started", logging.INFO, run_id=run_id,
                           nonce_id=prepared.nonce_id)
            outcome = await dispatch.deliver(
                ctx.pool, self._client, prepared, chat_id=ctx.chat_id, sleep=self._sleep,
                clock=self._clock,
                finish=functools.partial(rollback.finish_undelivered, test_mode=ctx.test_mode))
            if outcome.append_failures:
                await ctx.append_failed(outcome.append_failures[0], "rollback_dispatch")

    async def _guarded(self, ctx: Any, run_id: str,
                       handler: Callable[[Any, str], Awaitable[None]] | None = None) -> None:
        try:
            await (handler or self._handle)(ctx, run_id)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # one run never stops the dispatcher
            logs.log_event(log, "dispatch_task_failed", logging.ERROR, run_id=run_id,
                           error=type(exc).__name__,
                           sqlstate=getattr(exc, "sqlstate", None) or "")
        finally:
            self._tasks.pop(run_id, None)

    # -- scanning --------------------------------------------------------------
    async def scan(self, ctx: Any) -> list[str]:
        """Start a task for every ``approved`` run and every due ``rollback_pending`` run
        not already handled; return their IDs (approved first)."""
        if self._client is None:
            self._client = self._client_factory()
        async with ctx.pool.connection() as conn:
            cur = await conn.execute(_APPROVED_SQL, (SCAN_BATCH,))
            approved = [str(row[0]) for row in await cur.fetchall()]
            due = await rollback.due_run_ids(conn, test_mode=ctx.test_mode, limit=SCAN_BATCH)
        started = []
        for run_ids, handler in ((approved, self._handle), (due, self._handle_rollback)):
            for run_id in run_ids:
                if run_id in self._tasks:
                    continue
                self._tasks[run_id] = asyncio.ensure_future(
                    self._guarded(ctx, run_id, handler))
                started.append(run_id)
        return started

    async def drain(self) -> None:
        """Wait until every task started so far has finished (tests and shutdown)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks.values()), return_exceptions=True)

    async def close(self) -> None:
        for task in list(self._tasks.values()):
            task.cancel()
        await asyncio.gather(*list(self._tasks.values()), return_exceptions=True)
        self._tasks.clear()
        if self._client is not None:
            with contextlib.suppress(httpx.HTTPError, RuntimeError):
                await self._client.aclose()
            self._client = None

    # -- the duty --------------------------------------------------------------
    async def _next_notify(self, conn: psycopg.AsyncConnection) -> None:
        async for _note in conn.notifies(timeout=self.poll_interval, stop_after=1):
            self.wakeups += 1

    async def _wait(self, conn: psycopg.AsyncConnection, stop: asyncio.Event) -> None:
        """Until a NOTIFY arrives, the poll interval passes, or ``stop`` is set."""
        waiter = asyncio.ensure_future(self._next_notify(conn))
        stopper = asyncio.ensure_future(stop.wait())
        try:
            await asyncio.wait({waiter, stopper}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            stopper.cancel()
            if not waiter.done():
                waiter.cancel()  # only on stop; the connection is closed right after
            await asyncio.gather(waiter, stopper, return_exceptions=True)
        if not waiter.cancelled() and waiter.exception() is not None:
            # The LISTEN connection failed: the duty stops, so the worker exits and
            # restarts (4.5), rather than spinning on a dead connection.
            raise waiter.exception()

    async def run(self, ctx: Any, stop: asyncio.Event) -> None:
        """``LISTEN reflex_dispatch`` plus the poll, until ``stop`` is set."""
        conn = await connect_async(ctx.settings, password=self._password,
                                   application_name="reflex-worker-dispatch", autocommit=True)
        try:
            await conn.execute(sql.SQL("LISTEN {}").format(sql.Identifier(CHANNEL_DISPATCH)))
            with logs.task("dispatcher"):
                while not stop.is_set():
                    try:
                        await self.scan(ctx)
                    except psycopg.Error as exc:
                        logs.log_event(log, "dispatch_scan_failed", logging.ERROR,
                                       error=type(exc).__name__,
                                       sqlstate=getattr(exc, "sqlstate", None) or "")
                    await self._wait(conn, stop)
        finally:
            await self.close()
            with contextlib.suppress(psycopg.Error, OSError):
                await conn.close()


def make_duty(secrets: WorkerSecrets, *, password: str
              ) -> Callable[[Any, asyncio.Event], Awaitable[None]]:
    """The duty for :class:`reflex.worker.main.Worker` ``extra_duties``."""
    return Dispatcher(secrets.dispatch_key, secrets.rollback_ring, password=password).run
