"""Per-check state machine, snooze, rate limit and the state file (erratum E-04).

Standard library only (host module).

States of one check::

    ok ──fail──▶ failing ──fail × N──▶ alerted ──pass──▶ (resolved) ok
     ▲              │                     │  ▲
     └────pass──────┘                     │  └─ fail: repeat after realert_s,
                                          │     at snooze expiry, or retry an
                                          │     undelivered alert next run
                                          └─ snoozed_until: no repeat until then

- ``failing`` counts consecutive failures; the first alert goes out at the
  N-th (``WATCHDOG_ALERT_AFTER``, default 2). A pass while ``failing`` returns
  to ``ok`` silently (nothing was ever sent).
- ``alerted`` repeats at most every ``realert_s`` (default 30 min) while the
  check still fails; a snooze suppresses repeats until it expires, and an
  expired snooze with the check still failing alerts at once.
- An alert Telegram did not accept stays ``undelivered`` and is retried on
  the next run (no rate limit applies to a message nobody received).
- A pass while ``alerted`` resolves: one "Resolved" message, back to ``ok``.
- A re-check requested by a button press resolves only if the check passes
  now; otherwise it re-alerts immediately (``recheck_failed``), whatever the
  rate limit.

All times are POSIX seconds (``time.time()``), injected by the caller.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field, fields, replace
from pathlib import Path
from typing import Any, Final

OK: Final = "ok"
FAILING: Final = "failing"
ALERTED: Final = "alerted"
STATUSES: Final = (OK, FAILING, ALERTED)
STATE_VERSION: Final = 1
ALERT_MEMORY_S: Final = 7 * 86400  # alert refs older than this are forgotten


@dataclass(frozen=True)
class Policy:
    alert_after: int
    realert_s: int
    snooze_s: int


@dataclass(frozen=True)
class CheckState:
    status: str = OK
    failures: int = 0
    first_failed_at: float | None = None
    last_detail: str = ""
    alert_ref: str | None = None
    last_alert_at: float | None = None
    snoozed_until: float | None = None
    undelivered: bool = False

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_json(cls, data: Any) -> CheckState:
        if not isinstance(data, dict):
            return cls()
        known = {f.name for f in fields(cls)}
        values = {k: v for k, v in data.items() if k in known}
        state = cls(**values)
        if state.status not in STATUSES:
            return cls()
        return state


@dataclass(frozen=True)
class Decision:
    """What the caller must do after a transition.

    ``action`` is ``none``, ``alert`` (``kind`` one of alert, realert,
    recheck_failed, snooze_expired), ``resolved`` (``how`` auto or recheck) or
    ``passed`` (a re-check of a check that was not alerted: an information reply).
    """

    action: str = "none"
    kind: str = ""
    how: str = ""


NONE: Final = Decision()


def _fail_common(cs: CheckState, detail: str, now: float) -> CheckState:
    return replace(cs, failures=cs.failures + 1, last_detail=detail,
                   first_failed_at=cs.first_failed_at if cs.first_failed_at is not None else now)


def observe(cs: CheckState, ok: bool, detail: str, now: float,
            policy: Policy) -> tuple[CheckState, Decision]:
    """One scheduled run's result for one check."""
    if ok:
        if cs.status == ALERTED:
            return CheckState(), Decision("resolved", how="auto")
        return CheckState(), NONE
    cs = _fail_common(cs, detail, now)
    if cs.status in (OK, FAILING):
        if cs.failures >= policy.alert_after:
            return replace(cs, status=ALERTED), Decision("alert", kind="alert")
        return replace(cs, status=FAILING), NONE
    # alerted and still failing
    if cs.snoozed_until is not None:
        if now < cs.snoozed_until:
            return cs, NONE
        return replace(cs, snoozed_until=None), Decision("alert", kind="snooze_expired")
    if cs.undelivered:
        return cs, Decision("alert", kind="realert")
    if cs.last_alert_at is None or now - cs.last_alert_at >= policy.realert_s:
        return cs, Decision("alert", kind="realert")
    return cs, NONE


def recheck(cs: CheckState, ok: bool, detail: str, now: float) -> tuple[CheckState, Decision]:
    """The result of a re-check requested by a button press."""
    if ok:
        if cs.status == ALERTED:
            return CheckState(), Decision("resolved", how="recheck")
        return CheckState(), Decision("passed")
    cs = _fail_common(cs, detail, now)
    return replace(cs, status=ALERTED, snoozed_until=None), Decision("alert", kind="recheck_failed")


def alert_sent(cs: CheckState, alert_ref: str, now: float, delivered: bool) -> CheckState:
    """Record an alert message for this check (delivered or not)."""
    return replace(cs, alert_ref=alert_ref, undelivered=not delivered,
                   last_alert_at=now if delivered else cs.last_alert_at)


def snooze(cs: CheckState, until: float) -> tuple[CheckState, bool]:
    """Snooze an alerted check until ``until``; ``False`` when there is nothing to snooze."""
    if cs.status != ALERTED:
        return cs, False
    return replace(cs, snoozed_until=until), True


# --------------------------------------------------------------------------
# State file
# --------------------------------------------------------------------------
@dataclass
class WatchdogState:
    checks: dict[str, CheckState] = field(default_factory=dict)
    alerts: dict[str, dict[str, Any]] = field(default_factory=dict)  # ref -> {checks, sent_at}
    request_cursor: int | None = None
    last_run_at: float | None = None

    def check(self, check_id: str) -> CheckState:
        return self.checks.get(check_id, CheckState())

    def remember_alert(self, ref: str, check_ids: list[str], now: float) -> None:
        self.alerts[ref] = {"checks": list(check_ids), "sent_at": now}

    def prune(self, now: float) -> None:
        live = {cs.alert_ref for cs in self.checks.values() if cs.alert_ref}
        for ref in list(self.alerts):
            sent = self.alerts[ref].get("sent_at")
            if ref not in live and (not isinstance(sent, (int, float))
                                    or now - sent > ALERT_MEMORY_S):
                del self.alerts[ref]

    def to_json(self) -> dict[str, Any]:
        return {
            "version": STATE_VERSION,
            "checks": {k: v.to_json() for k, v in sorted(self.checks.items())},
            "alerts": self.alerts,
            "request_cursor": self.request_cursor,
            "last_run_at": self.last_run_at,
        }

    @classmethod
    def from_json(cls, data: Any) -> WatchdogState:
        if not isinstance(data, dict) or data.get("version") != STATE_VERSION:
            raise ValueError("unsupported state file")
        checks = data.get("checks") or {}
        alerts = data.get("alerts") or {}
        cursor = data.get("request_cursor")
        last = data.get("last_run_at")
        if not isinstance(checks, dict) or not isinstance(alerts, dict):
            raise ValueError("malformed state file")
        return cls(
            checks={str(k): CheckState.from_json(v) for k, v in checks.items()},
            alerts={str(k): v for k, v in alerts.items() if isinstance(v, dict)},
            request_cursor=cursor if isinstance(cursor, int) else None,
            last_run_at=last if isinstance(last, (int, float)) else None,
        )


def atomic_write(path: Path, text: str, mode: int) -> None:
    """Write ``text`` to ``path`` atomically: same-directory temp file, fsync, rename, fsync dir."""
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, text.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def load_state(path: Path, now: float) -> tuple[WatchdogState, str | None]:
    """The saved state, or a fresh one. A corrupt file is moved aside, never overwritten.

    Returns ``(state, note)`` where ``note`` names what happened when the file
    could not be used (``None`` when it loaded or did not exist).
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return WatchdogState(), None
    try:
        return WatchdogState.from_json(json.loads(text)), None
    except (ValueError, TypeError):
        aside = path.with_name(f"{path.name}.corrupt-{int(now)}")
        os.replace(path, aside)
        return WatchdogState(), f"state file unreadable, moved to {aside.name}"


def save_state(path: Path, state: WatchdogState) -> None:
    atomic_write(path, json.dumps(state.to_json(), indent=1, sort_keys=True) + "\n", 0o600)
