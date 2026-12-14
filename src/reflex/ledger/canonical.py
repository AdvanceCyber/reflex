"""Ledger entry canonical form and hash (spec 3.7) [REQ-LED-001, REQ-LED-007].

The canonical object holds every ledger column except ``canonical`` and
``hash``::

    {"actor": {"id": …, "type": …}, "event_type": …, "occurred_at": …,
     "payload": {…}, "prev_hash": "<64 hex>", "seq": n, "subject": {…},
     "tenant_id": "<uuid>"}

``canonical`` is its RFC 8785 (JCS) serialisation from ``rfc8785.dumps()``,
stored as text; ``hash`` is SHA-256 over the 32 raw bytes of ``prev_hash``
followed by the UTF-8 bytes of ``canonical``. Genesis ``prev_hash`` is 32 zero
bytes.

Payload values are strings or integers only (|n| <= 2**53 - 1). The helpers
here apply the spec's conversions before anything is canonicalised: UUIDs
become lowercase hyphenated strings, IP addresses ``str(ip_address(x))``,
timestamps the ``occurred_at`` format, lists comma-joined strings, flags
``0``/``1``; strings longer than 512 characters are truncated with ``…``.
Floats, nulls, nested objects and anything else are refused, because the
database link guard (spec 3.3) and ``verify`` compare the parsed canonical
text with the ``subject`` and ``payload`` columns and only the int/string
subset round-trips exactly through ``jsonb``.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import uuid
from collections.abc import Iterable, Mapping
from typing import Any, Final

import rfc8785

from reflex.constants import ACTOR_TYPES, LEDGER_EVENTS

GENESIS_HASH: Final = bytes(32)
HASH_LEN: Final = 32
MAX_SAFE_INTEGER: Final = 2**53 - 1
MAX_STRING_CHARS: Final = 512
ELLIPSIS: Final = "…"
ACTOR_ID_MAX_CHARS: Final = 128  # ledger.actor_id CHECK (spec 3.2)
TIMESTAMP_FORMAT: Final = "%Y-%m-%dT%H:%M:%S.%fZ"
SUBJECT_KEYS: Final = frozenset({"alert_id", "approval_id", "incident_id", "run_id"})
CANONICAL_KEYS: Final = frozenset(
    {"actor", "event_type", "occurred_at", "payload", "prev_hash", "seq", "subject", "tenant_id"}
)


class CanonicalError(ValueError):
    """A value cannot enter a ledger entry under the spec 3.7 rules."""


# --------------------------------------------------------------------------
# Value conversions
# --------------------------------------------------------------------------
def format_timestamp(value: dt.datetime) -> str:
    """``YYYY-MM-DDTHH:MM:SS.ffffffZ`` in UTC; naive datetimes are refused."""
    if not isinstance(value, dt.datetime):
        raise CanonicalError("timestamp must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise CanonicalError("timestamp must be timezone-aware")
    return value.astimezone(dt.UTC).strftime(TIMESTAMP_FORMAT)


def uuid_text(value: uuid.UUID | str) -> str:
    """A UUID as its lowercase hyphenated string."""
    try:
        return str(value if isinstance(value, uuid.UUID) else uuid.UUID(str(value)))
    except (ValueError, AttributeError, TypeError):
        raise CanonicalError("not a UUID") from None


def ip_text(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """``str(ipaddress.ip_address(value))``."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise CanonicalError("not an IP address") from None


def flag(value: bool) -> int:
    """A flag as ``0`` or ``1``."""
    if not isinstance(value, bool):
        raise CanonicalError("flag must be a bool")
    return int(value)


def joined(values: Iterable[str]) -> str:
    """A list as a comma-joined string (``affected_agents: "013,014"``)."""
    if isinstance(values, (str, bytes)):
        raise CanonicalError("joined() takes an iterable of strings, not a string")
    items = list(values)
    if not all(isinstance(item, str) for item in items):
        raise CanonicalError("joined() items must be strings")
    return ",".join(items)


def truncate(text: str) -> str:
    """Strings over 512 characters become their first 511 characters plus ``…``."""
    if len(text) > MAX_STRING_CHARS:
        return text[: MAX_STRING_CHARS - 1] + ELLIPSIS
    return text


def _check_text(text: str) -> str:
    # PostgreSQL text and jsonb cannot hold NUL, and lone surrogates are not
    # UTF-8: either would make the INSERT fail after the state change.
    if "\x00" in text:
        raise CanonicalError("string contains NUL")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise CanonicalError("string is not valid Unicode (lone surrogate)") from None
    return text


def payload_value(value: Any) -> str | int:
    """Convert one payload value to the canonical string-or-integer form."""
    if isinstance(value, bool):  # before int: bool is an int subclass
        return int(value)
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalError("integer outside +/-(2**53 - 1)")
        return value
    if isinstance(value, str):
        return truncate(_check_text(value))
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return str(value)
    if isinstance(value, dt.datetime):
        return format_timestamp(value)
    if isinstance(value, (list, tuple, frozenset, set)):
        if isinstance(value, (set, frozenset)):
            raise CanonicalError("sets have no order; pass a sorted list")
        return truncate(_check_text(joined(value)))
    if isinstance(value, float):
        raise CanonicalError("floats are not allowed in ledger payloads")
    if value is None:
        raise CanonicalError("null is not allowed in ledger payloads")
    raise CanonicalError(f"{type(value).__name__} is not allowed in ledger payloads")


def normalise_payload(payload: Mapping[str, Any]) -> dict[str, str | int]:
    """Every payload value converted by :func:`payload_value`."""
    if not isinstance(payload, Mapping):
        raise CanonicalError("payload must be an object")
    out: dict[str, str | int] = {}
    for key, value in payload.items():
        if not isinstance(key, str):
            raise CanonicalError("payload keys must be strings")
        try:
            out[key] = payload_value(value)
        except CanonicalError as exc:
            raise CanonicalError(f"payload.{key}: {exc}") from None
    return out


def normalise_subject(subject: Mapping[str, Any]) -> dict[str, str]:
    """Subject UUIDs as lowercase strings; ``None`` values are dropped (never null)."""
    if not isinstance(subject, Mapping):
        raise CanonicalError("subject must be an object")
    out: dict[str, str] = {}
    for key, value in subject.items():
        if key not in SUBJECT_KEYS:
            raise CanonicalError(f"unknown subject key {key!r}")
        if value is None:
            continue
        try:
            out[key] = uuid_text(value)
        except CanonicalError:
            raise CanonicalError(f"subject.{key}: not a UUID") from None
    return out


# --------------------------------------------------------------------------
# Canonical object, text and hash
# --------------------------------------------------------------------------
def canonical_object(
    *,
    seq: int,
    prev_hash: bytes,
    occurred_at: dt.datetime | str,
    tenant_id: uuid.UUID | str,
    event_type: str,
    actor_type: str,
    actor_id: str,
    subject: Mapping[str, Any],
    payload: Mapping[str, Any],
) -> dict[str, Any]:
    """Build the spec 3.7 canonical object, converting and checking every field."""
    if isinstance(seq, bool) or not isinstance(seq, int) or not 1 <= seq <= MAX_SAFE_INTEGER:
        raise CanonicalError("seq must be an integer >= 1")
    if not isinstance(prev_hash, (bytes, bytearray, memoryview)) or len(prev_hash) != HASH_LEN:
        raise CanonicalError("prev_hash must be 32 bytes")
    if event_type not in LEDGER_EVENTS:
        raise CanonicalError(f"unknown event type {event_type!r}")
    if actor_type not in ACTOR_TYPES:
        raise CanonicalError(f"unknown actor type {actor_type!r}")
    if not isinstance(actor_id, str) or not 1 <= len(actor_id) <= ACTOR_ID_MAX_CHARS:
        raise CanonicalError("actor_id must be 1 to 128 characters")
    _check_text(actor_id)
    if isinstance(occurred_at, str):
        try:
            parsed = dt.datetime.strptime(occurred_at, TIMESTAMP_FORMAT)
        except ValueError:
            raise CanonicalError("occurred_at is not in the ledger timestamp format") from None
        occurred_text = format_timestamp(parsed.replace(tzinfo=dt.UTC))
    else:
        occurred_text = format_timestamp(occurred_at)
    return {
        "actor": {"id": actor_id, "type": actor_type},
        "event_type": event_type,
        "occurred_at": occurred_text,
        "payload": normalise_payload(payload),
        "prev_hash": bytes(prev_hash).hex(),
        "seq": seq,
        "subject": normalise_subject(subject),
        "tenant_id": uuid_text(tenant_id),
    }


def _check_tree(value: Any, path: str) -> None:
    """Refuse anything outside the int/string/object subset before JCS sees it."""
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalError(f"{path}: object keys must be strings")
            _check_text(key)
            _check_tree(item, f"{path}.{key}")
    elif isinstance(value, bool) or value is None or isinstance(value, float):
        raise CanonicalError(f"{path}: {type(value).__name__} is not allowed")
    elif isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalError(f"{path}: integer outside +/-(2**53 - 1)")
    elif isinstance(value, str):
        _check_text(value)
    else:
        raise CanonicalError(f"{path}: {type(value).__name__} is not allowed")


def canonicalise(obj: Mapping[str, Any]) -> str:
    """RFC 8785 text of ``obj`` (int/string/object subset only)."""
    _check_tree(dict(obj), "$")
    try:
        return rfc8785.dumps(obj).decode("utf-8")
    except rfc8785.CanonicalizationError as exc:  # pragma: no cover - _check_tree refuses first
        raise CanonicalError(str(exc)) from None


def entry_hash(prev_hash: bytes, canonical: str) -> bytes:
    """SHA-256(prev_hash raw bytes || UTF-8 canonical)."""
    if len(prev_hash) != HASH_LEN:
        raise CanonicalError("prev_hash must be 32 bytes")
    return hashlib.sha256(bytes(prev_hash) + canonical.encode("utf-8")).digest()


# --------------------------------------------------------------------------
# Row check (the link guard's rules, spec 3.3, used by verify)
# --------------------------------------------------------------------------
def column_mismatch(canonical: str, row: Mapping[str, Any]) -> str | None:
    """Compare the parsed ``canonical`` text with a ledger row's columns.

    ``row`` holds ``seq``, ``event_type``, ``tenant_id``, ``prev_hash`` (bytes),
    ``occurred_at`` (aware datetime), ``actor_type``, ``actor_id``, ``subject``
    and ``payload`` (decoded ``jsonb``). Returns the name of the first field
    that differs, or ``None`` when the text and the columns agree. The
    canonical object must hold exactly the eight spec 3.7 keys.
    """
    try:
        c = json.loads(canonical)
    except ValueError:
        return "canonical_not_json"
    if not isinstance(c, dict):
        return "canonical_not_object"
    if set(c) != CANONICAL_KEYS:
        return "canonical_keys"
    seq = c.get("seq")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq != row["seq"]:
        return "seq"
    if c.get("event_type") != row["event_type"]:
        return "event_type"
    if c.get("tenant_id") != str(row["tenant_id"]):
        return "tenant_id"
    if c.get("prev_hash") != bytes(row["prev_hash"]).hex():
        return "prev_hash"
    occurred = row["occurred_at"]
    if not isinstance(occurred, dt.datetime) or c.get("occurred_at") != format_timestamp(occurred):
        return "occurred_at"
    actor = c.get("actor")
    if not isinstance(actor, dict) or set(actor) != {"id", "type"}:
        return "actor"
    if actor.get("type") != row["actor_type"]:
        return "actor_type"
    if actor.get("id") != row["actor_id"]:
        return "actor_id"
    if not _json_equal(c.get("subject"), row["subject"]):
        return "subject"
    if not _json_equal(c.get("payload"), row["payload"]):
        return "payload"
    return None


def _json_equal(a: Any, b: Any) -> bool:
    """Structural equality that, unlike ``==``, keeps ``1``, ``1.0`` and ``True`` apart."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b, strict=True))
    return bool(a == b)
