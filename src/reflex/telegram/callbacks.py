"""Telegram callback data, card integrity and decision handling (spec 6.4, 6.5)
[REQ-TG-004, REQ-TG-011, REQ-TG-015, REQ-APR-002..006, REQ-RB-003, REQ-CISO-004,
REQ-CISO-036].

**Grammar.** ``callback_data = "rfx:" action ":" ref``, ``action`` ``a``
(approve), ``d`` (deny) or ``r`` (roll back), ``ref = base64url(run_id.bytes)``
without padding (22 characters), 28 bytes in all. Parsed with
``^rfx:([adr]):([A-Za-z0-9_-]{22})$``. The ref is opaque: authorisation always
comes from the database.

**Malformed ``rfx:`` data** (the prefix matches, the grammar does not):
"Not recognised. Use the Reflex page.", error ``telegram_callback_malformed``,
the card-mismatch escalation notice, no ledger entry (A-20).

**Handling** (:func:`handle`) runs inside the poller's per-update transaction.
Approve and deny go through :func:`reflex.services.decisions.decide`, the
single decision path, and roll back through
:func:`reflex.services.rollback.request_rollback`; both receive a
:class:`Decider` for channel ``telegram`` (the approver looked up by
``telegram_user_id = from.id`` only; chat ID and names are never used) and the
6.5 card check as ``integrity``. Those services write the ``decisions`` row and,
for refusals, ``decision_refused``. A grammatical ref naming no run is
``card_mismatch``: this module writes that ``decisions`` row (no run) and
``decision_refused`` itself.

**Card integrity** (:class:`CardIntegrity`, 6.5), on ``callback_query.message``:

1. absent, or ``date`` 0 (``InaccessibleMessage``) → ``message_inaccessible``;
2. ``(chat.id, message_id)`` must be a ``telegram_messages`` row of this run of
   a kind that can carry the action (``card`` for ``a``/``d``/``r``, ``notice``
   for ``r`` only) → else ``card_mismatch``;
3. ``h = sha256(message.text)``. Equal to the newest ``text_hashes`` entry: pass
   if the action is in that entry's ``refs``, else ``card_mismatch`` (a
   markup-only edit, the token-theft signal);
3a. ``a``/``d`` on an approval that is ``expired`` or past its deadline: ``h`` in
   ``history_sha256`` → ``expired`` with no escalation, else ``card_mismatch``;
3b. ``a``/``d`` on an approval denied by revalidation: ``h`` in
   ``history_sha256`` → the stored ``revalidation:<r>`` with no escalation and
   no state change, else ``card_mismatch``;
4. ``h`` equal to an older entry whose ``refs`` hold the action, superseded at
   most 30 s ago → ``card_stale``; otherwise ``card_mismatch``.

Every ``card_mismatch`` logs ``card_mismatch run_id from_id`` and queues the
escalation notice (at most one per 10 min); ``card_stale``, ``expired`` via 3a
and ``revalidation:<r>`` via 3b raise nothing.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import logging
import re
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

import psycopg
from psycopg.rows import dict_row

from reflex import logs
from reflex.config import Settings
from reflex.constants import (
    APPROVAL_DENIED,
    APPROVAL_EXPIRED,
    APPROVAL_PENDING,
    CHANNEL_TELEGRAM,
    DECISION_APPROVE,
    DECISION_DENY,
    DECISION_ROLLBACK,
    EV_DECISION_REFUSED,
    OUTCOME_REFUSED,
    REVALIDATION_PREFIX,
    TENANT_ZERO_ID,
)
from reflex.ledger.append import append_events_async
from reflex.ledger.events import Event
from reflex.services import decisions, rollback
from reflex.services.clock import db_now_async
from reflex.services.decisions import Decider, DecisionResult

log = logging.getLogger("reflex.telegram")

PREFIX: Final = "rfx:"
MAX_DATA_BYTES: Final = 64
GRAMMAR: Final = re.compile(r"^rfx:([adr]):([A-Za-z0-9_-]{22})$")
STALE_WINDOW_S: Final = 30
MAX_TELEGRAM_ID: Final = 2**63 - 1

# Refusal reasons of 6.4 / 6.5 (3.8).
CARD_MISMATCH: Final = "card_mismatch"
CARD_STALE: Final = "card_stale"
MESSAGE_INACCESSIBLE: Final = "message_inaccessible"
NOT_APPROVER: Final = decisions.NOT_APPROVER
ALREADY_DECIDED: Final = decisions.ALREADY_DECIDED
EXPIRED: Final = decisions.EXPIRED
INVALID_STATE: Final = rollback.INVALID_STATE

TEXT_MALFORMED: Final = "Not recognised. Use the Reflex page."
TEXT_APPROVED: Final = "Approved. Dispatching."
TEXT_DENIED: Final = "Denied."
TEXT_ROLLBACK: Final = "Rollback requested."
REFUSAL_TEXT: Final = {
    NOT_APPROVER: "Refused: you are not an approver for this tenant.",
    ALREADY_DECIDED: "Already decided.",
    EXPIRED: "Expired: no action taken.",
    CARD_MISMATCH: "Refused: this card does not match Reflex's record. Use the Reflex page.",
    CARD_STALE: "Card updated, tap again.",
    MESSAGE_INACCESSIBLE: "Refused: message not accessible. Use the Reflex page.",
}

ACTIONS: Final = {"a": DECISION_APPROVE, "d": DECISION_DENY, "r": DECISION_ROLLBACK}

_ROW_SQL: Final = (
    "SELECT kind, text_hashes, history_sha256 FROM reflex.telegram_messages"
    " WHERE run_id = %s AND chat_id = %s AND message_id = %s AND kind = ANY(%s)"
    " ORDER BY kind LIMIT 1"
)
_APPROVAL_SQL: Final = (
    "SELECT status, deadline, decided_reason FROM reflex.approvals WHERE run_id = %s"
)
_NO_RUN_DECISION_SQL: Final = (
    "INSERT INTO reflex.decisions (tenant_id, channel, decision, telegram_user_id,"
    " presented_identifier, outcome, reason, telegram_update_id, decided_at)"
    " VALUES (%s, 'telegram', %s, %s, %s, 'refused', %s, %s, %s) RETURNING id"
)


# --------------------------------------------------------------------------
# Grammar and identity
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class ParsedData:
    action: str  # a | d | r
    run_id: uuid.UUID


def is_rfx(data: object) -> bool:
    """Callback data in Reflex's namespace (route it to :func:`handle`)."""
    return isinstance(data, str) and data.startswith(PREFIX)


def callback_data(action: str, ref: str) -> str:
    """``rfx:<action>:<ref>``, checked against the grammar and the 64-byte limit."""
    data = f"{PREFIX}{action}:{ref}"
    if not GRAMMAR.fullmatch(data) or len(data.encode("utf-8")) > MAX_DATA_BYTES:
        raise ValueError("callback data outside the 6.4 grammar")
    return data


def parse(data: object) -> ParsedData | None:
    """The 6.4 grammar; ``None`` for anything else (including over 64 bytes)."""
    if not isinstance(data, str) or len(data.encode("utf-8")) > MAX_DATA_BYTES:
        return None
    match = GRAMMAR.fullmatch(data)
    if match is None:
        return None
    try:
        raw = base64.urlsafe_b64decode(match.group(2) + "==")
    except (binascii.Error, ValueError):
        return None
    if len(raw) != 16:
        return None
    return ParsedData(match.group(1), uuid.UUID(bytes=raw))


def telegram_user_id(value: object) -> int | None:
    """``from.id`` as a positive 63-bit integer, else ``None`` (ADV-TG-03)."""
    if isinstance(value, int) and not isinstance(value, bool) and 0 < value <= MAX_TELEGRAM_ID:
        return value
    return None


def presented(sender: object) -> str:
    """``presented_identifier = str(from.id)`` (at most 128 characters)."""
    if not isinstance(sender, Mapping) or "id" not in sender:
        return "missing"
    return str(sender.get("id"))[:128] or "empty"


def telegram_decider(callback_query: Mapping[str, Any], update_id: int | None) -> Decider:
    """The Telegram :class:`Decider`: identity is the numeric ``from.id`` only (REQ-APR-002)."""
    sender = callback_query.get("from")
    tg_id = telegram_user_id(sender.get("id")) if isinstance(sender, Mapping) else None
    ident = presented(sender)
    return Decider(channel=CHANNEL_TELEGRAM, presented_identifier=ident, actor_type="approver",
                   actor_id=f"telegram:{tg_id}" if tg_id is not None else "telegram:invalid",
                   telegram_user_id=tg_id, telegram_update_id=update_id)


# --------------------------------------------------------------------------
# Card integrity (6.5)
# --------------------------------------------------------------------------
def text_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_at(value: Any) -> dt.datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _entries(value: Any) -> list[Mapping[str, Any]]:
    return [e for e in value if isinstance(e, Mapping)] if isinstance(value, list) else []


def _refs(entry: Mapping[str, Any]) -> Sequence[str]:
    refs = entry.get("refs")
    return refs if isinstance(refs, list) else ()


class CardIntegrity:
    """The 6.5 check as the ``integrity`` hook of the decision and rollback services.

    Called with the run already locked (6.4 step 1, which also serialises T4);
    returns the refusal reason or ``None``. ``escalate`` is set for every
    ``card_mismatch``.
    """

    def __init__(self, callback_query: Mapping[str, Any], action: str, *, test_mode: bool
                 ) -> None:
        self.callback_query = callback_query
        self.action = action
        self.test_mode = test_mode
        self.reason: str | None = None
        self.escalate = False

    async def __call__(self, conn: psycopg.AsyncConnection, run: Mapping[str, Any]
                       ) -> str | None:
        self.reason = await self._check(conn, run)
        self.escalate = self.reason == CARD_MISMATCH
        return self.reason

    async def _check(self, conn: psycopg.AsyncConnection, run: Mapping[str, Any]) -> str | None:
        message = self.callback_query.get("message")
        if not isinstance(message, Mapping):
            return MESSAGE_INACCESSIBLE  # rule 1
        date = message.get("date")
        if not isinstance(date, int) or isinstance(date, bool) or date == 0:
            return MESSAGE_INACCESSIBLE
        chat = message.get("chat")
        chat_id = telegram_int(chat.get("id")) if isinstance(chat, Mapping) else None
        message_id = telegram_int(message.get("message_id"))
        if chat_id is None or message_id is None:
            return CARD_MISMATCH
        kinds = ["card", "notice"] if self.action == "r" else ["card"]  # rule 2 (A-22)
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_ROW_SQL, (run["id"], chat_id, message_id, kinds))
            row = await cur.fetchone()
        if row is None:
            return CARD_MISMATCH
        text = message.get("text")
        h = text_sha256(text if isinstance(text, str) else "")
        hashes = _entries(row["text_hashes"])
        history = set(row["history_sha256"] or ())
        if hashes and hashes[-1].get("sha256") == h:  # rule 3
            return None if self.action in _refs(hashes[-1]) else CARD_MISMATCH
        if self.action in ("a", "d"):
            now = await db_now_async(conn, self.test_mode)
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(_APPROVAL_SQL, (run["id"],))
                approval = await cur.fetchone()
            if approval is not None:
                status = approval["status"]
                if status == APPROVAL_EXPIRED or (
                        status == APPROVAL_PENDING and approval["deadline"] <= now):
                    return EXPIRED if h in history else CARD_MISMATCH  # rule 3a
                reason = approval["decided_reason"] or ""
                if status == APPROVAL_DENIED and reason.startswith(REVALIDATION_PREFIX):
                    return reason if h in history else CARD_MISMATCH  # rule 3b
        else:
            now = await db_now_async(conn, self.test_mode)
        for older, newer in zip(hashes, hashes[1:], strict=False):  # rule 4
            if older.get("sha256") != h or self.action not in _refs(older):
                continue
            superseded = _parse_at(newer.get("at"))
            if superseded is not None and (now - superseded).total_seconds() <= STALE_WINDOW_S:
                return CARD_STALE
        return CARD_MISMATCH


def telegram_int(value: object) -> int | None:
    """A Telegram chat or message ID (signed 64-bit integer), else ``None``."""
    if isinstance(value, int) and not isinstance(value, bool) and -2**63 <= value <= 2**63 - 1:
        return value
    return None


# --------------------------------------------------------------------------
# Handling (6.4)
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class CallbackOutcome:
    """What the poller answers after commit, and what was decided."""

    text: str
    outcome: str  # accepted | refused | malformed
    reason: str | None
    escalated: bool


def refusal_text(result: DecisionResult) -> str:
    """The 6.4 answer for a refused decision or rollback request."""
    reason = result.reason or ""
    if reason == INVALID_STATE:
        return f"Rollback is not available in state {result.run_state}."
    if reason.startswith(REVALIDATION_PREFIX):
        return f"Refused: proposal no longer valid ({reason[len(REVALIDATION_PREFIX):]})."
    return REFUSAL_TEXT.get(reason, REFUSAL_TEXT[CARD_MISMATCH])


EscalationHook = Callable[[psycopg.AsyncConnection], Awaitable[bool]]


async def _no_run(conn: psycopg.AsyncConnection, decider: Decider, decision: str,
                  test_mode: bool) -> None:
    """``card_mismatch`` for a grammatical ref naming no run: decisions row and ledger."""
    now = await db_now_async(conn, test_mode)
    cur = await conn.execute(_NO_RUN_DECISION_SQL, (
        TENANT_ZERO_ID, decision, decider.telegram_user_id, decider.presented_identifier,
        CARD_MISMATCH, decider.telegram_update_id, now))
    decision_id = str((await cur.fetchone())[0])
    await append_events_async(conn, Event(
        event_type=EV_DECISION_REFUSED, tenant_id=TENANT_ZERO_ID,
        actor_type=decider.actor_type, actor_id=decider.actor_id, subject={},
        payload={"decision_id": decision_id, "decision": decision, "reason": CARD_MISMATCH,
                 "channel": CHANNEL_TELEGRAM,
                 "presented_identifier": decider.presented_identifier}))


async def handle(conn: psycopg.AsyncConnection, callback_query: Mapping[str, Any], *,
                 update_id: int | None, settings: Settings, test_mode: bool,
                 escalate: EscalationHook) -> CallbackOutcome:
    """One ``rfx:`` callback inside the caller's transaction (6.4 steps 1 to 6).

    ``escalate(conn)`` queues the card-mismatch notice (rate limited by the
    caller) in the same transaction. The caller advances the offset, commits,
    then answers with ``text``.
    """
    sender = callback_query.get("from")
    from_ident = presented(sender)
    parsed = parse(callback_query.get("data"))
    if parsed is None:
        logs.log_event(log, "telegram_callback_malformed", logging.ERROR, from_id=from_ident)
        await escalate(conn)
        return CallbackOutcome(TEXT_MALFORMED, "malformed", None, True)

    decider = telegram_decider(callback_query, update_id)
    decision = ACTIONS[parsed.action]
    integrity = CardIntegrity(callback_query, parsed.action, test_mode=test_mode)
    if parsed.action == "r":
        result = await rollback.request_rollback(conn, parsed.run_id, decider,
                                                 test_mode=test_mode, integrity=integrity)
    else:
        result = await decisions.decide(conn, parsed.run_id, decision, decider, settings,
                                        test_mode=test_mode, integrity=integrity)
    if result is None:  # 6.4 step 1: no run
        await _no_run(conn, decider, decision, test_mode)
        logs.log_event(log, "card_mismatch", logging.ERROR, run_id=str(parsed.run_id),
                       from_id=from_ident)
        await escalate(conn)
        return CallbackOutcome(REFUSAL_TEXT[CARD_MISMATCH], OUTCOME_REFUSED, CARD_MISMATCH,
                               True)
    if result.accepted:
        text = {"a": TEXT_APPROVED, "d": TEXT_DENIED, "r": TEXT_ROLLBACK}[parsed.action]
        logs.log_event(log, "telegram_decision", logging.INFO, run_id=result.run_id,
                       decision=decision, outcome="accepted")
        return CallbackOutcome(text, result.outcome, None, False)
    escalated = False
    if result.reason == CARD_MISMATCH:
        logs.log_event(log, "card_mismatch", logging.ERROR, run_id=result.run_id,
                       from_id=from_ident)
        await escalate(conn)
        escalated = True
    logs.log_event(log, "telegram_decision", logging.INFO, run_id=result.run_id,
                   decision=decision, outcome="refused", reason=result.reason)
    return CallbackOutcome(refusal_text(result), result.outcome, result.reason, escalated)
