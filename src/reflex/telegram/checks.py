"""Telegram startup checks and shared runtime state (spec 6.2, 6.3, 6.7) [REQ-TG-001,
REQ-TG-002, REQ-CISO-012, REQ-CISO-014].

:class:`TelegramRuntime` is the one in-process view of the Telegram subsystem
that the poller (6.3) and the outbox sender (6.7) share. It runs the three
6.2 checks, in this order, at worker step 4 (before the poller lock is
taken), and again whenever the poller finds one of them due:

1. ``getMe``: ``result.id`` must equal ``REFLEX_TELEGRAM_BOT_ID``. One line
   ``telegram_getme id username can_join_groups supports_inline_queries`` is
   always logged. Another ID is ``bot_id_mismatch``: no ``getUpdates`` and no
   send or edit from this process (the token belongs to another bot), retried
   every 10 min. ``can_join_groups`` or ``supports_inline_queries`` true logs
   ``telegram_botfather_drift`` and queues one notice per startup; polling
   continues (A-33). A transport or HTTP error is ``error``, retried with the
   6.3 backoff.
2. ``getWebhookInfo``: ``result.url`` must be empty. A URL is ``conflict``:
   ``telegram_webhook_set host=<host only>``, one notice per transition into
   ``conflict``, no polling, re-checked every 10 min. Reflex never removes a
   webhook (A-21). The poller repeats this check every 10 min while polling.
3. ``getChat(REFLEX_TELEGRAM_APPROVAL_CHAT_ID)``: ``type == "private"`` and the
   ID equal to the ``telegram_user_id`` of an active approver of tenant zero;
   otherwise ``error`` and ``telegram_chat_invalid type=<type>``: the outbox
   sends nothing, polling still runs so taps on older cards are answered and
   refused normally. Re-checked every 10 min and after any change to the
   active approvers (``reflex approver add`` or ``remove``), which the poller
   detects by comparing the approvers' fingerprint on every loop.

An empty token file is a startup error for the Telegram subsystem only
(``poller_status = 'error'``, ``telegram_token_missing``); the rest of the
worker runs.
"""

from __future__ import annotations

import logging
import time
import urllib.parse
from collections.abc import Callable, Mapping
from typing import Any, Final

import psycopg
from psycopg_pool import AsyncConnectionPool

from reflex import logs
from reflex.config import Settings
from reflex.constants import TENANT_ZERO_ID
from reflex.telegram.client import BotClient, TelegramError, TelegramTransportError

log = logging.getLogger("reflex.telegram")

RECHECK_S: Final = 600.0  # 10 min: getMe after a mismatch, getWebhookInfo, getChat
BACKOFF_S: Final = (1.0, 2.0, 4.0, 8.0, 16.0, 30.0)  # 6.3, cap 30 s
FAILURES_BEFORE_ERROR: Final = 3
MISMATCH_NOTICE_INTERVAL_S: Final = 600.0  # card_mismatch escalation: at most one per 10 min

NOTICE_PREFIX: Final = "Reflex notice: "
CONFLICT_NOTICE: Final = (NOTICE_PREFIX + "another consumer or a webhook is using the Reflex bot"
                          " token. Polling stopped. Follow the bot-token rotation runbook.")
MISMATCH_NOTICE: Final = (NOTICE_PREFIX + "a tap on a card Reflex did not send was refused. The"
                          " bot token may be compromised. Follow the bot-token rotation runbook.")
DRIFT_NOTICE: Final = (NOTICE_PREFIX + "bot settings changed: can_join_groups={groups},"
                       " supports_inline_queries={inline}.")

STATUS_STARTING: Final = "starting"
STATUS_OK: Final = "ok"
STATUS_CONFLICT: Final = "conflict"
STATUS_ERROR: Final = "error"
STATUS_MISMATCH: Final = "bot_id_mismatch"
STATUS_DISABLED: Final = "disabled"

_STATUS_SQL: Final = (
    "UPDATE reflex.telegram_state SET poller_status = %s, updated_at = now()"
)
_POLLED_SQL: Final = (
    "UPDATE reflex.telegram_state SET poller_status = %s, last_poll_at = now(),"
    " updated_at = now()"
)
_WEBHOOK_CHECKED_SQL: Final = (
    "UPDATE reflex.telegram_state SET last_webhook_check_at = now(), updated_at = now()"
)
_ENABLED_SQL: Final = (
    "SELECT value FROM reflex.settings WHERE tenant_id IS NULL AND key = 'telegram_enabled'"
)
_APPROVERS_SQL: Final = (
    "SELECT coalesce(array_agg(telegram_user_id ORDER BY telegram_user_id), '{}')"
    " FROM reflex.approvers WHERE tenant_id = %s AND active AND telegram_user_id IS NOT NULL"
)
_NOTICE_SQL: Final = (
    "INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id, desired_text, priority)"
    " VALUES (%s, 'notice', %s, %s, 2)"
)


def _flag(value: Any) -> bool:
    return value is True


def backoff(failures: int) -> float:
    """Delay after ``failures`` consecutive failures (1, 2, 4, 8, 16, 30 s, capped)."""
    return BACKOFF_S[min(max(failures, 1), len(BACKOFF_S)) - 1]


class TelegramRuntime:
    """Shared state of the poller and the outbox in one worker process."""

    def __init__(self, settings: Settings, pool: AsyncConnectionPool, client: BotClient | None,
                 *, tenant_id: str = TENANT_ZERO_ID,
                 mono: Callable[[], float] = time.monotonic,
                 recheck_s: float = RECHECK_S) -> None:
        self.settings = settings
        self.pool = pool
        self.client = client
        self.tenant_id = tenant_id
        self.mono = mono
        self.recheck_s = recheck_s
        self.status: str | None = None
        # 6.2 check results: None = not run yet.
        self.me_ok: bool | None = None
        self.me_mismatch = False
        self.me_failures = 0
        self.next_me_at = 0.0
        self.webhook_ok: bool | None = None
        self.webhook_failures = 0
        self.next_webhook_at = 0.0
        self.chat_ok: bool | None = None
        self.chat_failures = 0
        self.next_chat_at = 0.0
        self.approvers_fp: tuple[int, ...] | None = None
        self.in_conflict = False
        self.drift_noticed = False
        self.token_missing_logged = False
        self.last_mismatch_notice: float | None = None

    # -- database helpers ------------------------------------------------------
    async def write_status(self, status: str, *, polled: bool = False) -> None:
        """``telegram_state.poller_status`` (and ``last_poll_at`` after a good poll)."""
        async with self.pool.connection() as conn:
            await conn.execute(_POLLED_SQL if polled else _STATUS_SQL, (status,))
        if status != self.status:
            logs.log_event(log, "telegram_status", logging.INFO, status=status)
        self.status = status

    async def telegram_enabled(self) -> bool:
        """``settings.telegram_enabled`` (missing = enabled, the seed value)."""
        async with self.pool.connection() as conn:
            cur = await conn.execute(_ENABLED_SQL)
            row = await cur.fetchone()
        return row is None or row[0] is not False

    async def approvers_fingerprint(self) -> tuple[int, ...]:
        async with self.pool.connection() as conn:
            cur = await conn.execute(_APPROVERS_SQL, (self.tenant_id,))
            row = await cur.fetchone()
        return tuple(int(x) for x in (row[0] if row else ()))

    async def queue_notice(self, text: str, conn: psycopg.AsyncConnection | None = None) -> None:
        """One 6.7 notice row (priority 2), in ``conn``'s transaction when given."""
        params = (self.tenant_id, self.settings.approval_chat_id, text)
        if conn is not None:
            await conn.execute(_NOTICE_SQL, params)
            return
        async with self.pool.connection() as own, own.transaction():
            await own.execute(_NOTICE_SQL, params)

    async def queue_mismatch_notice(self, conn: psycopg.AsyncConnection) -> bool:
        """The card-mismatch escalation notice, at most one per 10 min (6.7)."""
        now = self.mono()
        if self.last_mismatch_notice is not None \
                and now - self.last_mismatch_notice < MISMATCH_NOTICE_INTERVAL_S:
            return False
        await self.queue_notice(MISMATCH_NOTICE, conn)
        self.last_mismatch_notice = now
        return True

    async def enter_conflict(self) -> None:
        """``conflict``; one notice per transition into it (6.3, 6.7)."""
        if not self.in_conflict:
            await self.queue_notice(CONFLICT_NOTICE)
        self.in_conflict = True
        await self.write_status(STATUS_CONFLICT)

    # -- gates -----------------------------------------------------------------
    def token_present(self) -> bool:
        return self.client is not None

    async def note_token_missing(self) -> None:
        if not self.token_missing_logged:
            logs.log_event(log, "telegram_token_missing", logging.ERROR)
            self.token_missing_logged = True
        if self.status != STATUS_ERROR:
            await self.write_status(STATUS_ERROR)

    async def outbox_allowed(self) -> bool:
        """The 6.7 pause rule: enabled, our bot (``getMe`` passed), ``getChat`` passed."""
        if self.client is None or self.me_ok is not True or self.me_mismatch:
            return False
        if self.chat_ok is not True:
            return False
        return await self.telegram_enabled()

    # -- check 1: getMe --------------------------------------------------------
    async def check_me(self) -> bool:
        if self.client is None:
            await self.note_token_missing()
            return False
        try:
            me = await self.client.get_me()
        except TelegramError:
            self.me_ok = False
            self.me_failures += 1
            self.next_me_at = self.mono() + backoff(self.me_failures)
            await self.write_status(STATUS_ERROR)
            return False
        me = me if isinstance(me, Mapping) else {}
        bot_id = me.get("id")
        groups, inline = _flag(me.get("can_join_groups")), _flag(me.get("supports_inline_queries"))
        logs.log_event(log, "telegram_getme", logging.INFO, id=bot_id,
                       username=str(me.get("username") or "")[:64],
                       can_join_groups=str(groups).lower(),
                       supports_inline_queries=str(inline).lower())
        self.me_failures = 0
        if not isinstance(bot_id, int) or isinstance(bot_id, bool) \
                or bot_id != self.settings.telegram_bot_id:
            self.me_ok = False
            self.me_mismatch = True
            self.next_me_at = self.mono() + self.recheck_s
            logs.log_event(log, "bot_id_mismatch", logging.ERROR, got=bot_id)
            await self.write_status(STATUS_MISMATCH)
            return False
        if groups or inline:
            logs.log_event(log, "telegram_botfather_drift", logging.WARNING,
                           can_join_groups=str(groups).lower(),
                           supports_inline_queries=str(inline).lower())
            if not self.drift_noticed:
                await self.queue_notice(DRIFT_NOTICE.format(groups=str(groups).lower(),
                                                            inline=str(inline).lower()))
                self.drift_noticed = True
        self.me_ok = True
        self.me_mismatch = False
        return True

    # -- check 2: getWebhookInfo -----------------------------------------------
    async def check_webhook(self) -> bool:
        assert self.client is not None
        try:
            info = await self.client.get_webhook_info()
        except TelegramError:
            self.webhook_ok = False
            self.webhook_failures += 1
            self.next_webhook_at = self.mono() + backoff(self.webhook_failures)
            await self.write_status(STATUS_ERROR)
            return False
        self.webhook_failures = 0
        self.next_webhook_at = self.mono() + self.recheck_s
        async with self.pool.connection() as conn:
            await conn.execute(_WEBHOOK_CHECKED_SQL)
        url = info.get("url") if isinstance(info, Mapping) else None
        if url == "":
            self.webhook_ok = True
            return True
        host = ""
        if isinstance(url, str):
            try:
                host = urllib.parse.urlsplit(url).hostname or ""
            except ValueError:
                host = ""
        logs.log_event(log, "telegram_webhook_set", logging.ERROR, host=host[:255] or "unknown")
        self.webhook_ok = False
        await self.enter_conflict()
        return False

    # -- check 3: getChat ------------------------------------------------------
    async def check_chat(self) -> bool:
        assert self.client is not None
        self.approvers_fp = await self.approvers_fingerprint()
        try:
            chat = await self.client.get_chat(self.settings.approval_chat_id)
        except TelegramError as exc:
            self.chat_ok = False
            self.chat_failures += 1
            delay = backoff(self.chat_failures)
            if not isinstance(exc, TelegramTransportError) and exc.status in (400, 403):
                delay = self.recheck_s  # the chat itself is wrong or unreachable
                logs.log_event(log, "telegram_chat_invalid", logging.ERROR, type="unavailable")
            self.next_chat_at = self.mono() + delay
            await self.write_status(STATUS_ERROR)
            return False
        self.chat_failures = 0
        self.next_chat_at = self.mono() + self.recheck_s
        chat = chat if isinstance(chat, Mapping) else {}
        chat_type, chat_id = chat.get("type"), chat.get("id")
        valid_id = isinstance(chat_id, int) and not isinstance(chat_id, bool)
        if chat_type == "private" and valid_id and chat_id in self.approvers_fp:
            self.chat_ok = True
            return True
        self.chat_ok = False
        logs.log_event(log, "telegram_chat_invalid", logging.ERROR,
                       type=str(chat_type)[:32] if chat_type is not None else "missing")
        await self.write_status(STATUS_ERROR)
        return False

    # -- the 6.2 sequence ------------------------------------------------------
    async def startup(self, _ctx: Any = None) -> None:
        """Worker step 4: getMe, getWebhookInfo, getChat, in that order (never blocks long)."""
        if self.client is None:
            await self.note_token_missing()
            return
        await self.write_status(STATUS_STARTING)
        if not await self.check_me():
            return
        await self.check_webhook()
        await self.check_chat()

    def chat_due(self, fingerprint: tuple[int, ...]) -> bool:
        return self.mono() >= self.next_chat_at or fingerprint != self.approvers_fp
