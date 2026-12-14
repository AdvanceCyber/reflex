"""The Telegram outbox sender (spec 6.7, 6.6) [REQ-TG-010, REQ-TG-013, REQ-EXP-002,
REQ-PERF-002, REQ-PB-009, REQ-CB-002, REQ-RB-005].

Every outbound message is a ``telegram_messages`` row written inside the
state-changing transaction (``desired_text``, ``desired_buttons``,
``desired_version``, ``priority``, ``next_attempt_at``). One sender task drains
them:

- selection: ``sent_version < desired_version AND NOT failed AND
  next_attempt_at <= now() ORDER BY priority, next_attempt_at LIMIT 1`` (index
  ``telegram_outbox``); priority 0 = state edits including expiry, 1 = new cards
  and enrichment edits, 2 = notices and anchors, so edits always go first;
- pacing: at least 1.0 s between any two sends (one private chat);
- send: ``sendMessage`` when ``message_id IS NULL``, else ``editMessageText``
  with ``reply_markup`` (an empty keyboard removes the buttons). Plain text
  only, no formatting mode, and every send and edit carries
  ``"link_preview_options": {"is_disabled": true}``;
- success: ``message_id``, ``sent_version`` = the version sent, one
  ``text_hashes`` entry ``{"sha256", "at", "version", "refs"}`` (keep 3;
  ``refs`` is the sorted list of button actions sent with that version), the
  hex hash appended to ``history_sha256`` (keep 32) and ``markup_sha256``.
  "message is not modified" counts as success; "message to edit not found"
  clears ``message_id`` and sends a new message, whose ID becomes the bound ID;
- HTTP 429: every send pauses for ``parameters.retry_after`` seconds;
- other failures: up to 3 retries at 2 s, 10 s and 30 s (``attempts``,
  ``next_attempt_at``, ``last_error``); after the third retry ``failed = true``
  and ``telegram_send_failed``. The approval stays decidable on the page;
- paused while ``telegram_enabled`` is false, while ``getMe`` has not passed
  (including ``bot_id_mismatch``) or while the 6.2 ``getChat`` check fails.

The version written is the version read, under ``sent_version < version``, so
an edit queued while a send is in flight is sent next. Buttons are rebuilt from
the row's ``run_id`` (``rfx:<action>:<base64url(run_id)>``), one row, so a
button can only ever name the run whose row carries it.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from psycopg import sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from reflex import logs
from reflex.ledger.canonical import format_timestamp
from reflex.services.clock import now_sql
from reflex.telegram import callbacks, cards
from reflex.telegram.checks import TelegramRuntime
from reflex.telegram.client import TelegramApiError, TelegramError

log = logging.getLogger("reflex.telegram.outbox")

PACING_S: Final = 1.0
RETRY_DELAYS_S: Final = (2.0, 10.0, 30.0)
IDLE_S: Final = 0.5
TEXT_HASHES_KEEP: Final = 3
HISTORY_KEEP: Final = 32
NOT_MODIFIED: Final = "message is not modified"
EDIT_NOT_FOUND: Final = "message to edit not found"
NO_PREVIEW: Final = {"is_disabled": True}
LABELS: Final = {"a": cards.LABEL_APPROVE, "d": cards.LABEL_DENY, "r": cards.LABEL_ROLLBACK}

_SELECT_SQL: Final = (
    "SELECT id, kind, run_id, chat_id, message_id, desired_text, desired_buttons,"
    " desired_version, attempts FROM reflex.telegram_messages"
    " WHERE sent_version < desired_version AND NOT failed AND next_attempt_at <= now()"
    " ORDER BY priority, next_attempt_at LIMIT 1"
)
_HASHES_SQL: Final = (
    "SELECT text_hashes, history_sha256 FROM reflex.telegram_messages WHERE id = %s FOR UPDATE"
)
_SENT_SQL: Final = (
    "UPDATE reflex.telegram_messages SET message_id = %s, sent_version = %s,"
    " text_hashes = %s, history_sha256 = %s, markup_sha256 = %s, attempts = 0,"
    " last_error = NULL, updated_at = now() WHERE id = %s AND sent_version < %s"
)
_FAILED_SQL: Final = (
    "UPDATE reflex.telegram_messages SET attempts = %s, last_error = %s, failed = %s,"
    " next_attempt_at = now() + make_interval(secs => %s), updated_at = now() WHERE id = %s"
)
_CLEAR_MESSAGE_SQL: Final = (
    "UPDATE reflex.telegram_messages SET message_id = NULL, updated_at = now() WHERE id = %s"
)


class InvalidRow(ValueError):
    """A row the sender refuses to send (malformed buttons)."""


def inline_keyboard(run_id: Any, buttons: Any) -> tuple[dict[str, Any], list[str]]:
    """``(reply_markup, refs)`` for ``desired_buttons``: one row of ``rfx:`` buttons."""
    if not isinstance(buttons, list):
        raise InvalidRow("desired_buttons is not a list")
    row: list[dict[str, str]] = []
    refs: list[str] = []
    for button in buttons:
        action = button.get("action") if isinstance(button, Mapping) else None
        if action not in LABELS or action in refs:
            raise InvalidRow("button action outside a/d/r or repeated")
        if run_id is None:
            raise InvalidRow("buttons on a row without a run")
        data = callbacks.callback_data(action, cards.button_ref(run_id))
        row.append({"text": LABELS[action], "callback_data": data})
        refs.append(action)
    return {"inline_keyboard": [row] if row else []}, sorted(refs)


def markup_digest(markup: Mapping[str, Any]) -> bytes:
    return hashlib.sha256(json.dumps(markup, sort_keys=True, separators=(",", ":"))
                          .encode("utf-8")).digest()


@dataclass
class SendResult:
    """One pass of :meth:`Outbox.send_one`."""

    row_id: str | None = None
    method: str | None = None
    outcome: str = "idle"  # idle | paused | sent | retry | failed | rate_limited | invalid


class Outbox:
    """The single 6.7 sender task of the active worker."""

    def __init__(self, rt: TelegramRuntime, *, test_mode: bool, pacing_s: float = PACING_S,
                 retry_delays_s: Sequence[float] = RETRY_DELAYS_S, idle_s: float = IDLE_S,
                 clock: Callable[[], float] | None = None,
                 sleep: Callable[[float], Any] = asyncio.sleep) -> None:
        self.rt = rt
        self.test_mode = test_mode
        self.pacing_s = pacing_s
        self.retry_delays_s = tuple(retry_delays_s)
        self.idle_s = idle_s
        self.clock = clock or rt.mono
        self.sleep = sleep
        self.last_send_at: float | None = None
        self.paused_until = 0.0

    async def _wait_turn(self) -> None:
        """Pacing (1 s between sends) and the global 429 pause."""
        while True:
            now = self.clock()
            wait = self.paused_until - now
            if self.last_send_at is not None:
                wait = max(wait, self.last_send_at + self.pacing_s - now)
            if wait <= 0:
                return
            await self.sleep(wait)

    async def send_one(self) -> SendResult:
        """Send the next due row, if any and if sending is allowed."""
        if not await self.rt.outbox_allowed():
            return SendResult(outcome="paused")
        async with self.rt.pool.connection() as conn, conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_SELECT_SQL)
            row = await cur.fetchone()
        if row is None:
            return SendResult()
        row_id = str(row["id"])
        try:
            markup, refs = inline_keyboard(row["run_id"], row["desired_buttons"])
        except (InvalidRow, ValueError) as exc:
            logs.log_event(log, "telegram_send_failed", logging.ERROR, row_id=row_id,
                           reason=str(exc)[:120])
            await self._record_failure(row_id, row["attempts"], "invalid_buttons", final=True)
            return SendResult(row_id, None, "invalid")
        await self._wait_turn()
        message_id = row["message_id"]
        method = "sendMessage" if message_id is None else "editMessageText"
        try:
            message_id = await self._deliver(row, markup, message_id)
        except TelegramError as exc:
            self.last_send_at = self.clock()
            if exc.status == 429:
                self.paused_until = self.clock() + float(exc.retry_after or 1)
                logs.log_event(log, "telegram_rate_limited", logging.WARNING,
                               retry_after=exc.retry_after or 1)
                return SendResult(row_id, method, "rate_limited")
            error = f"{exc.method} {exc.status} {exc.description}"[:300]
            final = await self._record_failure(row_id, row["attempts"], error)
            return SendResult(row_id, method, "failed" if final else "retry")
        self.last_send_at = self.clock()
        await self._record_sent(row_id, message_id, row["desired_text"], row["desired_version"],
                                refs, markup)
        return SendResult(row_id, method, "sent")

    async def _deliver(self, row: Mapping[str, Any], markup: Mapping[str, Any],
                       message_id: int | None) -> int:
        """sendMessage or editMessageText; the message ID the row is bound to afterwards."""
        client = self.rt.client
        assert client is not None
        payload: dict[str, Any] = {"chat_id": row["chat_id"], "text": row["desired_text"],
                                   "link_preview_options": dict(NO_PREVIEW)}
        if message_id is not None:
            try:
                await client.edit_message_text({**payload, "message_id": message_id,
                                                "reply_markup": markup})
                return message_id
            except TelegramApiError as exc:
                description = exc.description.lower()
                if exc.status == 400 and NOT_MODIFIED in description:
                    return message_id
                if not (exc.status == 400 and EDIT_NOT_FOUND in description):
                    raise
            async with self.rt.pool.connection() as conn:
                await conn.execute(_CLEAR_MESSAGE_SQL, (row["id"],))
            logs.log_event(log, "telegram_edit_target_missing", logging.WARNING,
                           row_id=str(row["id"]))
            await self._wait_turn()
            self.last_send_at = self.clock()
        if markup["inline_keyboard"]:
            payload["reply_markup"] = markup
        result = await client.send_message(payload)
        new_id = result.get("message_id") if isinstance(result, Mapping) else None
        if not isinstance(new_id, int) or isinstance(new_id, bool):
            raise TelegramApiError("sendMessage", 200, "no message_id in the result")
        return new_id

    async def _record_sent(self, row_id: str, message_id: int, text: str, version: int,
                           refs: list[str], markup: Mapping[str, Any]) -> None:
        digest = callbacks.text_sha256(text)
        async with self.rt.pool.connection() as conn, conn.transaction():
            cur = await conn.execute(sql.SQL("SELECT {}").format(now_sql(self.test_mode)))
            at = format_timestamp((await cur.fetchone())[0])
            cur = await conn.execute(_HASHES_SQL, (row_id,))
            current = await cur.fetchone()
            if current is None:
                return
            hashes = [e for e in (current[0] or []) if isinstance(e, Mapping)]
            hashes.append({"sha256": digest, "at": at, "version": version, "refs": refs})
            history = list(current[1] or [])
            history.append(digest)
            await conn.execute(_SENT_SQL, (
                message_id, version, Jsonb(hashes[-TEXT_HASHES_KEEP:]),
                history[-HISTORY_KEEP:], markup_digest(markup), row_id, version))

    async def _record_failure(self, row_id: str, attempts: int, error: str, *,
                              final: bool = False) -> bool:
        """``attempts + 1``; retry at 2, 10, 30 s; ``failed`` after the third retry."""
        attempts += 1
        final = final or attempts > len(self.retry_delays_s)
        delay = 0.0 if final else self.retry_delays_s[attempts - 1]
        async with self.rt.pool.connection() as conn:
            await conn.execute(_FAILED_SQL, (attempts, error, final, delay, row_id))
        if final:
            logs.log_event(log, "telegram_send_failed", logging.ERROR, row_id=row_id,
                           attempts=attempts, error=error)
        return final

    async def run(self, stop: asyncio.Event) -> None:
        with logs.task("telegram_outbox"):
            while not stop.is_set():
                try:
                    result = await self.send_one()
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # a database hiccup never kills the sender
                    logs.log_event(log, "telegram_outbox_error", logging.ERROR,
                                   error=type(exc).__name__)
                    result = SendResult(outcome="error")
                if result.outcome in ("idle", "paused", "error"):
                    try:
                        await asyncio.wait_for(stop.wait(), self.idle_s)
                    except TimeoutError:
                        pass
