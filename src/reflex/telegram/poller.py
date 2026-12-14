"""The Telegram long-poll consumer (spec 6.3, 6.4; erratum E-04) [REQ-TG-002, REQ-TG-003,
REQ-TG-004, REQ-OPS-007].

Runs only while the worker holds ``LOCK_TELEGRAM_POLLER`` (3.5), so at most one
poller exists, and it is the only ``getUpdates`` consumer of the bot token:
long-poll only, never a webhook. Loop:

1. ``settings.telegram_enabled`` false: ``poller_status = 'disabled'``, sleep
   5 s, repeat. ``reflex telegram disable`` therefore stops polling within one
   long-poll (≤ 30 s plus 5 s), and the outbox pauses too (A-25).
2. The 6.2 gates: ``getMe`` must have passed (a mismatch is re-checked every
   10 min, an error with backoff), ``getWebhookInfo`` must show no webhook
   (re-checked every 10 min while polling), and ``getChat`` is re-run every
   10 min or when the active approvers change. A failing ``getChat`` does not
   stop polling.
3. ``getUpdates {"offset", "timeout": 30, "limit": 100, "allowed_updates":
   ["callback_query", "message"]}``. On success ``last_poll_at`` and status
   ``ok`` (``error`` while ``getChat`` fails); then each update, in
   ``update_id`` order, is processed in its own transaction that also sets
   ``update_offset = update_id + 1``. ``answerCallbackQuery`` is sent after that
   commit, exactly once. A crash between fetch and commit re-fetches the update;
   the decision service is idempotent under the run lock (``already_decided``).
4. Classification: ``rfx:`` callback data → :func:`reflex.telegram.callbacks.handle`;
   ``wd1:`` callback data → :func:`reflex.watchdog.callbacks.handle` (E-04) in
   the same per-update transaction, answered with its text after commit and
   not counted as ignored; anything else (a message, an edited message, a
   callback outside both namespaces) increments ``ignored_count`` in that same
   transaction and causes no Bot API call. More than 30 ignored updates in
   10 minutes logs ``telegram_ignored_rate`` once per 10 minutes.

Errors: HTTP 409 → ``conflict``, ``telegram_conflict``, one notice per
transition, wait 60 s, check ``getWebhookInfo``, retry. HTTP 401 or 404 →
``error``, wait 60 s, rerun ``getMe``. HTTP 429 → wait ``retry_after``. Anything
else → ``error`` after 3 consecutive failures, backoff 1, 2, 4, 8, 16, 30 s,
reset on success.

The watchdog handler is synchronous (it is shared with the host tooling), so
a ``wd1:`` update runs on a dedicated synchronous connection in a worker thread:
one transaction holds the handler's writes and the offset update.
"""

from __future__ import annotations

import asyncio
import collections
import logging
import time
from collections.abc import Callable, Mapping
from typing import Any, Final

import psycopg

from reflex import logs
from reflex.crypto.keyring import KeyRing
from reflex.db.pool import connect
from reflex.ledger.append import LedgerAppendError
from reflex.services import rollback
from reflex.telegram import callbacks
from reflex.telegram.checks import (
    FAILURES_BEFORE_ERROR,
    STATUS_DISABLED,
    STATUS_ERROR,
    STATUS_OK,
    TelegramRuntime,
    backoff,
)
from reflex.telegram.client import BotClient, TelegramError, TelegramTransportError
from reflex.telegram.outbox import Outbox
from reflex.watchdog import callbacks as wd_callbacks

log = logging.getLogger("reflex.telegram.poller")

POLL_TIMEOUT_S: Final = 30
POLL_LIMIT: Final = 100
DISABLED_SLEEP_S: Final = 5.0
CONFLICT_WAIT_S: Final = 60.0
AUTH_WAIT_S: Final = 60.0
IGNORED_WINDOW_S: Final = 600.0
IGNORED_WARN_OVER: Final = 30

_OFFSET_SQL: Final = "SELECT update_offset FROM reflex.telegram_state"
_ADVANCE_SQL: Final = (
    "UPDATE reflex.telegram_state SET update_offset = %s, updated_at = now()"
    " WHERE update_offset < %s"
)
_IGNORE_SQL: Final = (
    "UPDATE reflex.telegram_state SET update_offset = %s, ignored_count = ignored_count + 1,"
    " updated_at = now() WHERE update_offset < %s"
)

SyncConnect = Callable[[], psycopg.Connection]


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class Poller:
    """The 6.3 loop. ``ctx`` is the worker context (settings, pool, append-failure path)."""

    def __init__(self, ctx: Any, rt: TelegramRuntime, *, ring: KeyRing,
                 sync_connect: SyncConnect, poll_timeout: int = POLL_TIMEOUT_S,
                 disabled_sleep_s: float = DISABLED_SLEEP_S,
                 conflict_wait_s: float = CONFLICT_WAIT_S, auth_wait_s: float = AUTH_WAIT_S,
                 backoff_fn: Callable[[int], float] = backoff,
                 wall: Callable[[], float] = time.monotonic) -> None:
        self.ctx = ctx
        self.rt = rt
        self.ring = ring
        self.sync_connect = sync_connect
        self.poll_timeout = poll_timeout
        self.disabled_sleep_s = disabled_sleep_s
        self.conflict_wait_s = conflict_wait_s
        self.auth_wait_s = auth_wait_s
        self.backoff_fn = backoff_fn
        self.wall = wall
        self.failures = 0
        self.ignored_times: collections.deque[float] = collections.deque()
        self.last_ignored_warning: float | None = None
        self.answers = 0  # answerCallbackQuery calls made (tests read it)

    @property
    def settings(self):
        return self.ctx.settings

    # -- one iteration -----------------------------------------------------------
    async def step(self) -> float:
        """One loop iteration; returns how long to wait before the next one."""
        rt = self.rt
        if not await rt.telegram_enabled():
            if rt.status != STATUS_DISABLED:
                await rt.write_status(STATUS_DISABLED)
            return self.disabled_sleep_s
        if not rt.token_present():
            await rt.note_token_missing()
            return self.disabled_sleep_s
        if rt.me_ok is not True:
            if rt.mono() < rt.next_me_at:
                return min(self.disabled_sleep_s, rt.next_me_at - rt.mono())
            if not await rt.check_me():
                return min(self.disabled_sleep_s, max(0.0, rt.next_me_at - rt.mono()))
        if rt.webhook_ok is not True or rt.mono() >= rt.next_webhook_at:
            if rt.webhook_ok is not True and rt.mono() < rt.next_webhook_at:
                return min(self.disabled_sleep_s, rt.next_webhook_at - rt.mono())
            if not await rt.check_webhook():
                return min(self.disabled_sleep_s, max(0.0, rt.next_webhook_at - rt.mono()))
        if rt.chat_due(await rt.approvers_fingerprint()):
            await rt.check_chat()  # a failing getChat does not stop polling (6.2 check 3)
        return await self.poll_once()

    async def _offset(self) -> int:
        async with self.rt.pool.connection() as conn:
            cur = await conn.execute(_OFFSET_SQL)
            row = await cur.fetchone()
        return int(row[0]) if row else 0

    async def poll_once(self) -> float:
        """``getUpdates`` and the per-update transactions; the wait before the next poll."""
        rt = self.rt
        assert rt.client is not None
        offset = await self._offset()
        try:
            updates = await rt.client.get_updates(offset, timeout=self.poll_timeout,
                                                  limit=POLL_LIMIT,
                                                  read_timeout=self.poll_timeout + 10.0)
        except TelegramError as exc:
            return await self._poll_failed(exc)
        self.failures = 0
        if rt.in_conflict:
            rt.in_conflict = False
        await rt.write_status(STATUS_OK if rt.chat_ok is True else STATUS_ERROR, polled=True)
        if not isinstance(updates, list):
            return 0.0
        ordered = sorted((u for u in updates if isinstance(u, Mapping)
                          and _int(u.get("update_id")) is not None),
                         key=lambda u: u["update_id"])
        for update in ordered:
            if update["update_id"] < offset:
                continue  # already committed (a repeated delivery)
            try:
                await self.process(update)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # the update stays uncommitted; re-fetched next poll
                self.failures += 1
                logs.log_event(log, "telegram_update_failed", logging.ERROR,
                               update_id=update["update_id"], error=type(exc).__name__)
                if isinstance(exc, LedgerAppendError):
                    await self.ctx.append_failed(exc.sqlstate, "telegram_update")
                return self.backoff_fn(self.failures)
            offset = update["update_id"] + 1
        return 0.0

    async def _poll_failed(self, exc: TelegramError) -> float:
        rt = self.rt
        status = 0 if isinstance(exc, TelegramTransportError) else exc.status
        if status == 409:
            logs.log_event(log, "telegram_conflict", logging.ERROR)
            await rt.enter_conflict()
            rt.webhook_ok = False
            rt.next_webhook_at = rt.mono() + self.conflict_wait_s
            return self.conflict_wait_s
        if status in (401, 404):
            await rt.write_status(STATUS_ERROR)
            rt.me_ok = None
            rt.next_me_at = rt.mono() + self.auth_wait_s
            return self.auth_wait_s
        if status == 429:
            return float(exc.retry_after or 1)
        self.failures += 1
        if self.failures >= FAILURES_BEFORE_ERROR:
            await rt.write_status(STATUS_ERROR)
        return self.backoff_fn(self.failures)

    # -- one update --------------------------------------------------------------
    async def process(self, update: Mapping[str, Any]) -> None:
        update_id = update["update_id"]
        query = update.get("callback_query")
        data = query.get("data") if isinstance(query, Mapping) else None
        if isinstance(query, Mapping) and callbacks.is_rfx(data):
            await self._rfx(update_id, query)
        elif isinstance(query, Mapping) and wd_callbacks.is_watchdog_callback(data):
            await self._watchdog(update_id, query)
        else:
            await self._ignore(update_id)

    async def _answer(self, query: Mapping[str, Any], text: str) -> None:
        query_id = query.get("id")
        if not isinstance(query_id, str) or not query_id:
            return
        assert self.rt.client is not None
        self.answers += 1
        try:
            await self.rt.client.answer_callback_query(query_id, text)
        except TelegramError:
            pass  # logged by the client; exactly one answer, never retried

    async def _rfx(self, update_id: int, query: Mapping[str, Any]) -> None:
        try:
            async with self.rt.pool.connection() as conn, conn.transaction():
                outcome = await callbacks.handle(
                    conn, query, update_id=update_id, settings=self.settings,
                    test_mode=self.settings.test_mode, escalate=self.rt.queue_mismatch_notice)
                await conn.execute(_ADVANCE_SQL, (update_id + 1, update_id + 1))
        except LedgerAppendError as exc:
            parsed = callbacks.parse(query.get("data"))
            if parsed is None or parsed.action != "r":
                raise  # approve and deny stay uncommitted and are retried (deny over act)
            await self._rollback_not_recorded(update_id, query, parsed.run_id, exc)
            return
        await self._answer(query, outcome.text)

    async def _rollback_not_recorded(self, update_id: int, query: Mapping[str, Any],
                                     run_id: Any, exc: LedgerAppendError) -> None:
        """12.5.1 step 5: a Roll back tap while appends fail is answered "Not recorded" with
        the block's end and consumed (the offset advances, no ledger entry, no state change);
        the run's unblock stays due through T12 and the agent sweeper."""
        async with self.rt.pool.connection() as conn, conn.transaction():
            expires = await rollback.block_expires_at(conn, run_id)
            await conn.execute(_ADVANCE_SQL, (update_id + 1, update_id + 1))
        await self.ctx.append_failed(exc.sqlstate, "T12")
        await self._answer(query, rollback.not_recorded_text(expires))

    async def _watchdog(self, update_id: int, query: Mapping[str, Any]) -> None:
        def run() -> wd_callbacks.CallbackResult:
            conn = self.sync_connect()
            try:
                with conn.transaction():
                    result = wd_callbacks.handle(
                        conn, query, approval_chat_id=self.settings.approval_chat_id,
                        ring=self.ring)
                    conn.execute(_ADVANCE_SQL, (update_id + 1, update_id + 1))
                return result
            finally:
                conn.close()

        result = await asyncio.to_thread(run)
        await self._answer(query, result.text)

    async def _ignore(self, update_id: int) -> None:
        async with self.rt.pool.connection() as conn, conn.transaction():
            await conn.execute(_IGNORE_SQL, (update_id + 1, update_id + 1))
        now = self.wall()
        self.ignored_times.append(now)
        while self.ignored_times and now - self.ignored_times[0] > IGNORED_WINDOW_S:
            self.ignored_times.popleft()
        if len(self.ignored_times) > IGNORED_WARN_OVER and (
                self.last_ignored_warning is None
                or now - self.last_ignored_warning >= IGNORED_WINDOW_S):
            self.last_ignored_warning = now
            logs.log_event(log, "telegram_ignored_rate", logging.WARNING,
                           count=len(self.ignored_times))

    # -- the loop ------------------------------------------------------------------
    async def run(self, stop: asyncio.Event) -> None:
        with logs.task("telegram_poller"):
            while not stop.is_set():
                try:
                    wait = await self.step()
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # a database hiccup never kills the poller
                    self.failures += 1
                    logs.log_event(log, "telegram_poller_error", logging.ERROR,
                                   error=type(exc).__name__)
                    wait = self.backoff_fn(self.failures)
                if wait > 0:
                    try:
                        await asyncio.wait_for(stop.wait(), wait)
                    except TimeoutError:
                        pass


# --------------------------------------------------------------------------
# Worker wiring (4.5 steps 4 and 5)
# --------------------------------------------------------------------------
class TelegramSubsystem:
    """The worker's Telegram parts: step 4 checks, then the poller and outbox duties.

    The runtime is built on first use from the worker context (its pool). An
    empty token file builds no client: the checks record ``telegram_token_missing``
    and ``error``, the poller idles and the outbox stays paused; the rest of
    the worker runs (6.1).
    """

    def __init__(self, token: str | None, ring: KeyRing, *, password: str,
                 transport: Any = None, poller_options: Mapping[str, Any] | None = None,
                 outbox_options: Mapping[str, Any] | None = None,
                 sync_connect: SyncConnect | None = None) -> None:
        self._token = token
        self.ring = ring
        self._password = password
        self.transport = transport
        self.poller_options = dict(poller_options or {})
        self.outbox_options = dict(outbox_options or {})
        self._sync_connect = sync_connect
        self.rt: TelegramRuntime | None = None
        self.poller: Poller | None = None
        self.outbox: Outbox | None = None

    def __repr__(self) -> str:
        return "TelegramSubsystem()"

    def runtime(self, ctx: Any) -> TelegramRuntime:
        if self.rt is None:
            client = (BotClient(self._token, ctx.settings.telegram_api_base,
                                transport=self.transport) if self._token else None)
            self.rt = TelegramRuntime(ctx.settings, ctx.pool, client, tenant_id=ctx.tenant_id)
        return self.rt

    def _connect(self, ctx: Any) -> SyncConnect:
        if self._sync_connect is not None:
            return self._sync_connect
        password = self._password
        return lambda: connect(ctx.settings, password=password,
                               application_name="reflex-worker-watchdog-callback")

    async def startup(self, ctx: Any) -> None:
        """Worker step 4: the 6.2 checks (never blocks the worker on Telegram)."""
        try:
            await self.runtime(ctx).startup(ctx)
        except psycopg.Error as exc:
            logs.log_event(log, "telegram_startup_failed", logging.ERROR,
                           error=type(exc).__name__)

    async def poller_duty(self, ctx: Any, stop: asyncio.Event) -> None:
        rt = self.runtime(ctx)
        self.poller = Poller(ctx, rt, ring=self.ring, sync_connect=self._connect(ctx),
                             **self.poller_options)
        try:
            await self.poller.run(stop)
        finally:
            await self.aclose()

    async def outbox_duty(self, ctx: Any, stop: asyncio.Event) -> None:
        self.outbox = Outbox(self.runtime(ctx), test_mode=ctx.settings.test_mode,
                             **self.outbox_options)
        await self.outbox.run(stop)

    async def aclose(self) -> None:
        if self.rt is not None and self.rt.client is not None:
            await self.rt.client.aclose()
