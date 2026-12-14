"""Telegram texts of the host watchdog (erratum E-04) — standard library only (host module).

Plain text (no formatting mode), at most 4,000 characters: Telegram's limit is
4,096. An alert names what is down, since when, and the exact fix steps per
check; identical steps shared by several checks are printed once.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

MAX_TEXT: Final = 4000
TRUNCATED: Final = "\n… (truncated; full list: journalctl -u reflex-watchdog on the Reflex host)"
KIND_LABEL: Final = {
    "alert": "DOWN",
    "realert": "STILL DOWN",
    "recheck_failed": "STILL DOWN after your re-check",
    "snooze_expired": "STILL DOWN (snooze ended)",
}


@dataclass(frozen=True)
class AlertItem:
    check_id: str
    title: str
    detail: str
    kind: str
    first_failed_at: float | None
    failures: int
    fix: tuple[str, ...]


def utc(ts: float | None) -> str:
    if ts is None:
        return "unknown"
    return dt.datetime.fromtimestamp(ts, dt.UTC).strftime("%Y-%m-%d %H:%M UTC")


def _duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 3600:
        return f"{seconds // 60} min"
    return f"{seconds // 3600} h {seconds % 3600 // 60} min"


def clip(text: str) -> str:
    if len(text) <= MAX_TEXT:
        return text
    return text[: MAX_TEXT - len(TRUNCATED)] + TRUNCATED


def render_alert(items: Sequence[AlertItem], now: float) -> str:
    worst = items[0].kind
    for item in items:
        if item.kind == "recheck_failed":
            worst = item.kind
    lines = [f"Reflex watchdog: {KIND_LABEL.get(worst, 'DOWN')}", ""]
    for item in items:
        since = item.first_failed_at
        ago = f" ({_duration(now - since)} ago)" if since is not None else ""
        lines.append(f"[{item.check_id}] {item.title}")
        lines.append(f"  Problem: {item.detail}")
        lines.append(f"  Failing since {utc(since)}{ago}, {item.failures} failed run(s)")
    lines.append("")
    lines.append("Fix:")
    seen: set[str] = set()
    number = 0
    for item in items:
        new = [s for s in item.fix if s not in seen]
        if not new:
            continue
        lines.append(f"For {item.check_id}:")
        for step in new:
            seen.add(step)
            number += 1
            lines.append(f"{number}. {step}")
    lines.append("")
    lines.append('When it is fixed press "Fixed, re-check now": the watchdog re-runs these '
                 "checks within a minute and resolves only what passes.")
    return clip("\n".join(lines))


def render_resolved(entries: Sequence[tuple[str, str, float | None]], how: str, now: float) -> str:
    """``entries`` are ``(check_id, title, first_failed_at)``."""
    head = ("Resolved after your re-check" if how == "recheck" else "Resolved")
    lines = [f"Reflex watchdog: {head}", ""]
    for check_id, title, since in entries:
        down = f", down {_duration(now - since)}" if since is not None else ""
        lines.append(f"Resolved: {check_id} ({title}{down})")
    return clip("\n".join(lines))


def render_passed(check_ids: Sequence[str]) -> str:
    return clip("Reflex watchdog: re-check passed, nothing was failing: "
                + ", ".join(check_ids))


def render_snoozed(check_ids: Sequence[str], until: float) -> str:
    return clip(f"Reflex watchdog: snoozed until {utc(until)}: {', '.join(check_ids)}. "
                "If still failing then, the watchdog alerts again.")


def render_nothing_to_snooze() -> str:
    return "Reflex watchdog: nothing to snooze, no check of that alert is failing now."
