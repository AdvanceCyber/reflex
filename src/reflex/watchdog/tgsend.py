"""``sendMessage`` from the Reflex host — standard library only (host module).

The watchdog only ever calls ``sendMessage``. It never polls for updates: the
Reflex worker's poller is the sole long-poll consumer of the bot (6.3), and a
second consumer would steal its button presses. The token is read from the
file ``render-secrets.sh`` wrote for the worker (11.3), never from the
environment or argv; it appears only in the request URL built here, and no
error text, log line or exception carries it.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Final

TOKEN_RE: Final = re.compile(r"([0-9]{1,20}):[A-Za-z0-9_-]{30,}")
SEND_TIMEOUT_S: Final = 10.0


class TelegramSendError(RuntimeError):
    """``sendMessage`` failed; the message is safe to log (no token, no URL)."""


def read_token(path: Path, expected_bot_id: int) -> str:
    """The bot token from its file; refuses a token of another bot (6.2 ``getMe`` rule)."""
    try:
        value = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise TelegramSendError(f"token file unreadable ({type(exc).__name__})") from None
    m = TOKEN_RE.fullmatch(value)
    if m is None:
        raise TelegramSendError("token file empty or malformed")
    if int(m.group(1)) != expected_bot_id:
        raise TelegramSendError("token belongs to another bot (bot ID differs from reflex.env)")
    return value


Opener = Callable[..., Any]


def send_message(api_base: str, token: str, chat_id: int, text: str,
                 buttons: Sequence[tuple[str, str]] = (), *,
                 opener: Opener = urllib.request.urlopen) -> int:
    """Send ``text`` (plain) with one row of inline buttons ``(label, callback_data)``.

    Returns Telegram's ``message_id``; raises :class:`TelegramSendError`.
    """
    body: dict[str, Any] = {"chat_id": chat_id, "text": text,
                            "disable_web_page_preview": True}
    if buttons:
        body["reply_markup"] = {"inline_keyboard": [[
            {"text": label, "callback_data": data} for label, data in buttons]]}
    request = urllib.request.Request(
        f"{api_base}/bot{token}/sendMessage", data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with opener(request, timeout=SEND_TIMEOUT_S) as response:
            payload = json.loads(response.read(65536).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        description = ""
        try:
            description = str(json.loads(exc.read(4096).decode("utf-8")).get("description", ""))
        except (ValueError, OSError, AttributeError):
            pass
        raise TelegramSendError(f"HTTP {exc.code} {description[:200]}".strip()) from None
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise TelegramSendError(f"transport error ({type(exc).__name__})") from None
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        description = payload.get("description", "") if isinstance(payload, dict) else ""
        raise TelegramSendError(f"not ok: {str(description)[:200]}")
    result = payload.get("result")
    message_id = result.get("message_id") if isinstance(result, dict) else None
    if not isinstance(message_id, int):
        raise TelegramSendError("ok without a message_id")
    return message_id
