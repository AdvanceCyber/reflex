"""Watchdog button callback data: short, unguessable, HMAC-bound (erratum E-04).

Grammar (at most 45 bytes; Telegram allows 64)::

    callback_data = "wd1:" action ":" alert_ref ":" kid ":" mac
    action        = "r" (Fixed, re-check now) / "s" (Snooze 1 h)
    alert_ref     = 16 base64url characters (12 random bytes, one per alert message)
    kid           = "k" 1*4DIGIT (the rollback-token ring entry that keyed the MAC)
    mac           = 16 base64url characters: the first 12 bytes of
                    HMAC-SHA256(subkey, "wd1|" action "|" alert_ref "|" kid "|" chat_id)
    subkey        = HMAC-SHA256(ring key of kid, "reflex-watchdog-callback-v1")

The key is the existing ``REFLEX_ROLLBACK_TOKEN_KEY`` ring (5.3.1), which the
worker already mounts and the host's root can read where ``render-secrets.sh`` put
it. The fixed label separates the derived subkey from rollback-token use, so
no new secret is needed; the ring's rotation (11.5) also rotates these MACs.
The MAC binds the approval chat ID, so a button is valid only in that chat.

Standard library plus :mod:`reflex.crypto.keyring` only (host module).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from typing import Final

from reflex.constants import (
    WATCHDOG_ACTION_RECHECK,
    WATCHDOG_ACTION_SNOOZE,
    WATCHDOG_CALLBACK_KDF_LABEL,
    WATCHDOG_CALLBACK_PREFIX,
)
from reflex.crypto.keyring import KeyRing

ALERT_REF_RE: Final = re.compile(r"[A-Za-z0-9_-]{16}")
CALLBACK_RE: Final = re.compile(
    r"^wd1:([rs]):([A-Za-z0-9_-]{16}):(k[0-9]{1,4}):([A-Za-z0-9_-]{16})$"
)
ACTION_CODES: Final = {"r": WATCHDOG_ACTION_RECHECK, "s": WATCHDOG_ACTION_SNOOZE}
CODE_OF: Final = {v: k for k, v in ACTION_CODES.items()}
MAC_BYTES: Final = 12
MAX_CALLBACK_BYTES: Final = 64


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def new_alert_ref() -> str:
    """A fresh alert reference: 12 random bytes, 16 base64url characters."""
    return _b64u(secrets.token_bytes(12))


def subkey(ring_key: bytes) -> bytes:
    """The watchdog subkey derived from one ring entry (fixed label, HMAC-SHA256)."""
    return hmac.new(ring_key, WATCHDOG_CALLBACK_KDF_LABEL, hashlib.sha256).digest()


def _mac(ring_key: bytes, code: str, alert_ref: str, kid: str, chat_id: int) -> str:
    message = f"wd1|{code}|{alert_ref}|{kid}|{int(chat_id)}".encode("ascii")
    return _b64u(hmac.new(subkey(ring_key), message, hashlib.sha256).digest()[:MAC_BYTES])


def build(ring: KeyRing, action: str, alert_ref: str, chat_id: int) -> str:
    """The callback data for ``action`` on alert ``alert_ref``, signed by the active entry."""
    code = CODE_OF.get(action)
    if code is None:
        raise ValueError(f"unknown watchdog action {action!r}")
    if not ALERT_REF_RE.fullmatch(alert_ref):
        raise ValueError("alert_ref must be 16 base64url characters")
    mac = _mac(ring.active_key, code, alert_ref, ring.active, chat_id)
    data = f"{WATCHDOG_CALLBACK_PREFIX}{code}:{alert_ref}:{ring.active}:{mac}"
    if len(data.encode("ascii")) > MAX_CALLBACK_BYTES:  # cannot happen with the grammar above
        raise ValueError("callback data longer than 64 bytes")
    return data


@dataclass(frozen=True)
class ParsedCallback:
    """The fields of well-formed watchdog callback data (not yet verified)."""

    action: str
    alert_ref: str
    kid: str
    mac: str

    @property
    def code(self) -> str:
        return CODE_OF[self.action]


def is_watchdog(data: object) -> bool:
    """Whether callback data is in the watchdog namespace (prefix ``wd1:``)."""
    return isinstance(data, str) and data.startswith(WATCHDOG_CALLBACK_PREFIX)


def parse(data: object) -> ParsedCallback | None:
    """Parse watchdog callback data; ``None`` when it does not follow the grammar."""
    if not isinstance(data, str):
        return None
    m = CALLBACK_RE.fullmatch(data)
    if m is None:
        return None
    code, alert_ref, kid, mac = m.groups()
    return ParsedCallback(ACTION_CODES[code], alert_ref, kid, mac)


def verify(ring: KeyRing, parsed: ParsedCallback, chat_id: int) -> bool:
    """Constant-time MAC check with the ring entry the data names, bound to ``chat_id``."""
    for kid, key in ring.select(parsed.kid):
        expected = _mac(key, parsed.code, parsed.alert_ref, kid, chat_id)
        if hmac.compare_digest(expected.encode("ascii"), parsed.mac.encode("ascii")):
            return True
    return False
