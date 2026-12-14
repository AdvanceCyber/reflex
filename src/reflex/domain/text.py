"""Untrusted-text sanitiser and display formats (spec 6.6, 5.10.2) [REQ-CISO-011, REQ-CISO-001].

:func:`untrusted` is applied to every alert-derived string (``rule.description``,
``agent.name``, any ``data.*``, the snapshot ``agent_name``) before it is shown
on the operator pages or in Telegram:

1. ``unicodedata.normalize("NFC", s)``;
2. remove C0 (U+0000-U+001F, CR and LF included), DEL (U+007F), C1
   (U+0080-U+009F), the bidi controls U+202A-U+202E and U+2066-U+2069, and the
   zero-width characters U+200B-U+200F, U+2060 and U+FEFF;
3. defang: ``http`` at a word start becomes ``hxxp`` (case-insensitive),
   ``://`` becomes ``[://]``, and every ``.`` inside a ``host.tld``-shaped token
   (``[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)+``, which covers IPv4 addresses) becomes
   ``[.]``;
4. truncate to ``limit`` characters, appending ``…`` when cut.

The result is still plain text: HTML escaping is the template engine's job
(autoescape, 5.10.2), and Telegram messages are sent as plain text (6.6).

:func:`format_duration` and :func:`format_utc` are the 6.6 display formats.
"""

from __future__ import annotations

import datetime as dt
import re
import unicodedata
from typing import Final

DEFAULT_LIMIT: Final = 160
ELLIPSIS: Final = "…"


def _removal_table() -> dict[int, None]:
    points: list[int] = []
    points += range(0x00, 0x20)  # C0, including CR and LF
    points.append(0x7F)  # DEL
    points += range(0x80, 0xA0)  # C1
    points += range(0x202A, 0x202F)  # LRE, RLE, PDF, LRO, RLO
    points += range(0x2066, 0x206A)  # LRI, RLI, FSI, PDI
    points += range(0x200B, 0x2010)  # ZWSP, ZWNJ, ZWJ, LRM, RLM
    points += (0x2060, 0xFEFF)  # word joiner, BOM / ZWNBSP
    return dict.fromkeys(points)


_REMOVE: Final = _removal_table()
_HTTP_RE: Final = re.compile(r"\b(h)tt(p)", re.IGNORECASE)
_HOST_RE: Final = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


def untrusted(value: object, limit: int = DEFAULT_LIMIT) -> str:
    """Sanitise one alert-derived string for display (6.6). ``None`` becomes ``""``."""
    if limit < 1:
        raise ValueError("limit must be at least 1")
    text = "" if value is None else str(value)
    text = unicodedata.normalize("NFC", text)
    text = text.translate(_REMOVE)
    text = _HTTP_RE.sub(lambda m: f"{m.group(1)}xx{m.group(2)}", text)
    text = text.replace("://", "[://]")
    text = _HOST_RE.sub(lambda m: m.group(0).replace(".", "[.]"), text)
    if len(text) > limit:
        text = text[:limit] + ELLIPSIS
    return text


def format_duration(seconds: int | float) -> str:
    """``<h>h <mm>m`` (``1h 00m``, ``24h 00m``); below one hour ``<m>m <ss>s`` (6.6)."""
    total = max(0, int(seconds))
    if total >= 3600:
        hours, rest = divmod(total, 3600)
        return f"{hours}h {rest // 60:02d}m"
    minutes, secs = divmod(total, 60)
    return f"{minutes}m {secs:02d}s"


def format_utc(value: dt.datetime | None) -> str:
    """``YYYY-MM-DD HH:MM:SS UTC`` (5.10.2, 6.6); ``""`` for ``None``."""
    if value is None:
        return ""
    if value.tzinfo is None:
        raise ValueError("format_utc needs an aware datetime")
    return value.astimezone(dt.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
