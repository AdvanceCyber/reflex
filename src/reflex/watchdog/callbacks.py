"""Watchdog button presses inside Reflex (erratum E-04): the WP-17 poller calls :func:`handle`.

The host watchdog's alert messages carry two buttons whose ``callback_data``
starts with ``wd1:`` (:mod:`reflex.watchdog.tokens`). The Telegram poller
(6.3 step 4) routes such data here instead of to the decision handler; this
module never calls the Bot API itself. The caller answers the callback with
the returned text after its transaction commits, exactly as for ``rfx:``.

:func:`handle` runs inside the poller's per-update transaction (it opens a
savepoint), in order; the first failure decides the reply:

1. grammar (``wd1:<r|s>:<alert_ref>:<kid>:<mac>``): malformed → "Not
   recognised.", log error, nothing written (no decision is identifiable);
2. MAC with the rollback-token ring entry ``kid``, bound to the configured
   approval chat → invalid: "Refused: this button is not valid.", log error,
   nothing written (unauthenticated input never reaches the ledger);
3. the press comes from the approval chat (``message.chat.id``) →
   otherwise ``refused:wrong_chat``;
4. ``from.id`` is the ``telegram_user_id`` of an active approver of tenant
   zero (as 6.4 step 2) → otherwise ``refused:not_approver``;
5. replay: the accepted press of this alert and action has a fixed
   ``event_id`` (UUID5 of the alert reference and action); when the ledger
   already holds it the reply is "Already handled." and nothing is written;
6. accept: ledger ``watchdog_button_pressed`` (outcome ``accepted``, actor
   ``approver:<approvers.id>``). That ledger row *is* the request the host
   watchdog picks up on its next run (``reflex watchdog sync``, at most
   ~60 s later): a re-check resolves only the checks that pass then; the rest
   re-alert. Steps 3 and 4 also write one ledger row (the refusal).
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

import psycopg

from reflex import logs
from reflex.constants import (
    ACTOR_WATCHDOG_CALLBACK,
    EV_WATCHDOG_BUTTON_PRESSED,
    LOCK_LEDGER_APPEND,
    TENANT_ZERO_ID,
    WATCHDOG_ACTION_RECHECK,
)
from reflex.crypto.keyring import KeyRing
from reflex.db.tx import advisory_xact_lock
from reflex.ledger.append import append_events
from reflex.ledger.events import Event
from reflex.watchdog import tokens
from reflex.watchdog.sync import PRESENT_SQL

log = logging.getLogger("reflex.watchdog.callbacks")

# Fixed namespace for the UUID5 of an accepted press (replay key).
PRESS_NAMESPACE: Final = uuid.UUID("5f1d7c2e-8a43-4f0e-9b6d-7e1a0000c0de")

TEXT_MALFORMED: Final = "Not recognised."
TEXT_INVALID: Final = "Refused: this button is not valid."
TEXT_WRONG_CHAT: Final = "Refused: watchdog buttons work only in the approval chat."
TEXT_NOT_APPROVER: Final = "Refused: you are not an approver for this tenant."
TEXT_REPLAY: Final = "Already handled: the watchdog has this request."
TEXT_RECHECK: Final = ("Re-check requested{what}. The watchdog runs it within a minute and "
                       "resolves only what passes.")
TEXT_SNOOZE: Final = "Snooze requested{what} for 1 h. The watchdog confirms within a minute."

APPROVER_SQL: Final = (
    "SELECT id FROM reflex.approvers WHERE tenant_id = %s AND telegram_user_id = %s AND active"
)
CHECKS_SQL: Final = (
    "SELECT DISTINCT payload->>'check_id' FROM reflex.ledger"
    " WHERE event_type = 'watchdog_alert_sent' AND (payload->>'alert_ref') = %s"
)


@dataclass(frozen=True)
class CallbackResult:
    """What the poller does next: answer with ``text`` after commit."""

    text: str
    # malformed | invalid | replay | accepted | refused:wrong_chat | refused:not_approver
    outcome: str
    ledgered: bool


def is_watchdog_callback(data: object) -> bool:
    """``True`` for callback data in the watchdog namespace (route it to :func:`handle`)."""
    return tokens.is_watchdog(data)


def press_event_id(alert_ref: str, action: str) -> str:
    return str(uuid.uuid5(PRESS_NAMESPACE, f"{alert_ref}|{action}"))


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def handle(conn: psycopg.Connection, callback_query: Mapping[str, Any], *,
           approval_chat_id: int, ring: KeyRing,
           tenant_id: str = TENANT_ZERO_ID) -> CallbackResult:
    """Handle one ``wd1:`` callback query (see the module docstring for the order)."""
    data = callback_query.get("data")
    sender = callback_query.get("from")
    from_id = _int(sender.get("id")) if isinstance(sender, Mapping) else None
    message = callback_query.get("message")
    chat = message.get("chat") if isinstance(message, Mapping) else None
    chat_id = _int(chat.get("id")) if isinstance(chat, Mapping) else None

    parsed = tokens.parse(data)
    if parsed is None:
        logs.log_event(log, "watchdog_callback_malformed", logging.ERROR, from_id=from_id or 0)
        return CallbackResult(TEXT_MALFORMED, "malformed", False)
    if not tokens.verify(ring, parsed, approval_chat_id):
        logs.log_event(log, "watchdog_callback_invalid", logging.ERROR, from_id=from_id or 0,
                       kid=parsed.kid)
        return CallbackResult(TEXT_INVALID, "invalid", False)

    with conn.transaction():
        if chat_id != approval_chat_id:
            outcome, approver_id = "refused:wrong_chat", None
        else:
            row = (conn.execute(APPROVER_SQL, (tenant_id, from_id)).fetchone()
                   if from_id is not None else None)
            outcome = "accepted" if row is not None else "refused:not_approver"
            approver_id = str(row[0]) if row is not None else None
        advisory_xact_lock(conn, LOCK_LEDGER_APPEND)
        if outcome == "accepted":
            event_id = press_event_id(parsed.alert_ref, parsed.action)
            if conn.execute(PRESENT_SQL, ([event_id],)).fetchone() is not None:
                logs.log_event(log, "watchdog_callback_replay", logging.INFO,
                               alert_ref=parsed.alert_ref, action=parsed.action)
                return CallbackResult(TEXT_REPLAY, "replay", False)
        else:
            event_id = str(uuid.uuid4())
        check_ids = sorted(r[0] for r in conn.execute(CHECKS_SQL, (parsed.alert_ref,)).fetchall()
                           if r[0])
        append_events(conn, Event(
            event_type=EV_WATCHDOG_BUTTON_PRESSED, tenant_id=tenant_id,
            actor_type="approver" if approver_id else "system",
            actor_id=f"approver:{approver_id}" if approver_id else ACTOR_WATCHDOG_CALLBACK,
            payload={"event_id": event_id, "alert_ref": parsed.alert_ref,
                     "action": parsed.action, "outcome": outcome,
                     "check_id": ",".join(check_ids)[:512],
                     "presented_identifier": str(from_id) if from_id is not None else ""}))
    logs.log_event(log, "watchdog_callback", logging.INFO if outcome == "accepted"
                   else logging.WARNING, outcome=outcome, alert_ref=parsed.alert_ref,
                   action=parsed.action, from_id=from_id or 0)
    if outcome == "refused:wrong_chat":
        return CallbackResult(TEXT_WRONG_CHAT, outcome, True)
    if outcome == "refused:not_approver":
        return CallbackResult(TEXT_NOT_APPROVER, outcome, True)
    what = f" for {', '.join(check_ids)}" if check_ids else ""
    template = TEXT_RECHECK if parsed.action == WATCHDOG_ACTION_RECHECK else TEXT_SNOOZE
    return CallbackResult(template.format(what=what), outcome, True)
