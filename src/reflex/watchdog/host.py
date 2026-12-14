"""One run of the host watchdog (erratum E-04) — standard library only (host module).

``reflex-watchdog.timer`` starts ``reflex-watchdog.service`` every 60 s; each
start is one :meth:`Watchdog.run`:

1. take ``<state dir>/lock`` (a second concurrent run exits 0 at once);
2. load the state file (a corrupt one is moved aside, never overwritten);
3. sync: send the spool to ``reflex watchdog sync`` inside the worker; drop
   what it appended or already had, move aside what it rejected, and receive
   the button presses recorded since the request cursor. With the database or
   the worker down this step fails, the spool stays, and the run goes on;
4. handle each press: "Fixed, re-check now" re-runs that alert's checks at
   once and resolves only those that pass (the rest re-alert at once);
   "Snooze 1 h" snoozes that alert's failing checks until press + 1 h;
5. run every check and apply the state machine (:mod:`.state`); send one
   alert message for every check that alerts this run (with the two
   buttons) and one "Resolved" message for every check that recovered;
6. spool one ledger event per check per alert, snooze and resolution, flush
   once more if the first sync worked, save the state, and write the public
   status file the off-host dead-man check reads (no secret, no detail text).

Every write is atomic; the state directory must be root-owned and not
group/world accessible, or the run refuses to start (exit 78).
"""

from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import json
import os
import stat
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, TextIO

from reflex.constants import (
    EV_WATCHDOG_ALERT_SENT,
    EV_WATCHDOG_RESOLVED,
    EV_WATCHDOG_SNOOZED,
    WATCHDOG_ACTION_RECHECK,
    WATCHDOG_ACTION_SNOOZE,
)
from reflex.crypto.keyring import KeyRing, KeyringError
from reflex.crypto.keyring import parse as parse_ring
from reflex.watchdog import checks as checks_mod
from reflex.watchdog import config as config_mod
from reflex.watchdog import messages, state, tokens
from reflex.watchdog.spool import MAX_BATCH, Spool, new_event
from reflex.watchdog.tgsend import TelegramSendError, read_token, send_message

EX_OK: Final = 0
EX_FAILED: Final = 1
EX_CONFIG: Final = 78
SYNC_TIMEOUT_S: Final = 60
STATUS_VERSION: Final = 1
BUTTON_RECHECK: Final = "Fixed, re-check now"
BUTTON_SNOOZE: Final = "Snooze 1 h"


def ledger_ts(ts: float) -> str:
    """The ledger timestamp format ``YYYY-MM-DDTHH:MM:SS.ffffffZ`` (spec 3.7)."""
    return dt.datetime.fromtimestamp(ts, dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class JsonLog:
    """One JSON object per line on a stream (the journal); never a secret value."""

    def __init__(self, stream: TextIO, clock: Callable[[], float] = time.time) -> None:
        self.stream = stream
        self.clock = clock

    def __call__(self, event: str, level: str = "info", **fields: Any) -> None:
        line = {"ts": ledger_ts(self.clock()), "service": "reflex-watchdog", "level": level,
                "event": event, **fields}
        self.stream.write(json.dumps(line, default=str, separators=(",", ":")) + "\n")
        self.stream.flush()


class SyncError(RuntimeError):
    pass


@dataclass
class SyncResult:
    done: set[str] = field(default_factory=set)
    rejected: dict[str, str] = field(default_factory=dict)
    requests: list[dict[str, Any]] = field(default_factory=list)
    head_seq: int = 0


Syncer = Callable[[Sequence[Mapping[str, Any]], int], SyncResult]
Sender = Callable[[str, Sequence[tuple[str, str]]], bool]


def parse_sync_output(text: str) -> SyncResult:
    """The JSON document ``reflex watchdog sync`` prints on stdout."""
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        raise SyncError("sync printed nothing")
    try:
        doc = json.loads(lines[-1])
    except ValueError:
        raise SyncError("sync output is not JSON") from None
    if not isinstance(doc, dict) or not isinstance(doc.get("head_seq"), int):
        raise SyncError("sync output has no head_seq")
    done = {str(x) for x in (doc.get("appended") or []) + (doc.get("present") or [])}
    rejected = {}
    for item in doc.get("rejected") or []:
        if isinstance(item, dict) and isinstance(item.get("event_id"), str):
            rejected[item["event_id"]] = str(item.get("error", "rejected"))[:300]
    requests = [r for r in doc.get("requests") or [] if isinstance(r, dict)
                and isinstance(r.get("seq"), int)]
    return SyncResult(done, rejected, requests, doc["head_seq"])


def compose_syncer(cfg: config_mod.WatchdogConfig, probe: checks_mod.Probe) -> Syncer:
    """``docker compose … exec -T reflex-worker reflex watchdog sync --after-seq N``."""

    def sync(records: Sequence[Mapping[str, Any]], after_seq: int) -> SyncResult:
        argv = [*cfg.compose_argv, "exec", "-T", cfg.sync_service, "reflex", "watchdog", "sync",
                "--after-seq", str(after_seq)]
        stdin = "".join(json.dumps(dict(r), separators=(",", ":")) + "\n" for r in records)
        try:
            out = probe.run(argv, timeout=SYNC_TIMEOUT_S, stdin=stdin)
        except checks_mod.ProbeError as exc:
            raise SyncError(str(exc)) from None
        if out.rc != 0:
            raise SyncError(f"exit {out.rc}: {' '.join(out.stderr.split())[-300:]}")
        return parse_sync_output(out.stdout)

    return sync


def telegram_sender(cfg: config_mod.WatchdogConfig, log: JsonLog) -> Sender:
    def send(text: str, buttons: Sequence[tuple[str, str]]) -> bool:
        if not cfg.telegram_enabled:
            log("telegram_disabled", "warning")
            return False
        try:
            token = read_token(cfg.token_file, cfg.telegram_bot_id)
            message_id = send_message(cfg.telegram_api_base, token, cfg.approval_chat_id, text,
                                      buttons)
        except TelegramSendError as exc:
            log("telegram_send_failed", "error", error=str(exc))
            return False
        log("telegram_sent", message_id=message_id)
        return True

    return send


def load_ring(path: Path) -> KeyRing:
    try:
        text = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise KeyringError(f"{path.name}: unreadable ({type(exc).__name__})") from None
    return parse_ring(text, name=path.name)


def check_state_dir(path: Path, owner_uid: int) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise config_mod.WatchdogConfigError(f"state dir {path}: {type(exc).__name__}") from None
    if not stat.S_ISDIR(st.st_mode):
        raise config_mod.WatchdogConfigError(f"state dir {path} is not a directory")
    if st.st_uid != owner_uid or st.st_mode & 0o077:
        raise config_mod.WatchdogConfigError(
            f"state dir {path} must be owned by uid {owner_uid} with mode 0700")


@dataclass
class RunSummary:
    checks: int = 0
    failing: list[str] = field(default_factory=list)
    alerts_sent: int = 0
    resolved: int = 0
    sync_ok: bool = False
    spool_pending: int = 0
    undelivered: list[str] = field(default_factory=list)


class Watchdog:
    def __init__(self, cfg: config_mod.WatchdogConfig, probe: checks_mod.Probe, *,
                 sender: Sender, syncer: Syncer, log: JsonLog,
                 ring_loader: Callable[[], KeyRing] | None = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.cfg = cfg
        self.probe = probe
        self.sender = sender
        self.syncer = syncer
        self.log = log
        self.ring_loader = ring_loader or (lambda: load_ring(cfg.keyring_file))
        self.clock = clock
        self.policy = state.Policy(cfg.alert_after, cfg.realert_s, cfg.snooze_s)
        self.state_file = cfg.state_dir / "state.json"
        self.spool = Spool(cfg.state_dir / "spool.jsonl")
        self._ring: KeyRing | None = None
        self._ring_tried = False

    # ------------------------------------------------------------ helpers
    def ring(self) -> KeyRing | None:
        if not self._ring_tried:
            self._ring_tried = True
            try:
                self._ring = self.ring_loader()
            except KeyringError as exc:
                self.log("callback_key_unavailable", "error", error=str(exc))
        return self._ring

    def _buttons(self, ref: str) -> list[tuple[str, str]]:
        ring = self.ring()
        if ring is None:
            return []
        chat = self.cfg.approval_chat_id
        return [(BUTTON_RECHECK, tokens.build(ring, WATCHDOG_ACTION_RECHECK, ref, chat)),
                (BUTTON_SNOOZE, tokens.build(ring, WATCHDOG_ACTION_SNOOZE, ref, chat))]

    def _sync(self, st: state.WatchdogState, extra_requests: bool = True) -> SyncResult | None:
        if not self.cfg.sync_enabled:
            return None
        records = self.spool.read()[:MAX_BATCH]
        after = st.request_cursor if (st.request_cursor is not None and extra_requests) else -1
        try:
            result = self.syncer(records, after)
        except SyncError as exc:
            self.log("sync_failed", "warning", error=str(exc), spool_pending=len(records))
            return None
        remaining = self.spool.settle(result.done, result.rejected)
        for eid, why in result.rejected.items():
            self.log("spool_event_rejected", "error", event_id=eid, error=why)
        self.log("sync_ok", flushed=len(result.done), rejected=len(result.rejected),
                 requests=len(result.requests), spool_pending=remaining)
        if st.request_cursor is None:
            # First contact (or lost state): start at the head; never replay old presses.
            st.request_cursor = result.head_seq
            result.requests = []
        return result

    # ------------------------------------------------------------ alerts
    def _send_alert(self, st: state.WatchdogState, items: list[tuple[checks_mod.CheckResult, str]],
                    now: float, events: list[dict[str, Any]], summary: RunSummary) -> None:
        if not items:
            return
        ref = tokens.new_alert_ref()
        rendered = []
        for result, kind in items:
            cs = st.check(result.check_id)
            rendered.append(messages.AlertItem(result.check_id, result.title, result.detail, kind,
                                               cs.first_failed_at, cs.failures, result.fix))
        buttons = self._buttons(ref)
        text = messages.render_alert(rendered, now)
        if not buttons:
            text = messages.clip(text + "\n(Buttons unavailable: the callback key could not be "
                                 "read. Re-check by waiting for the next run.)")
        delivered = self.sender(text, buttons)
        st.remember_alert(ref, [r.check_id for r, _ in items], now)
        for result, kind in items:
            cs = state.alert_sent(st.check(result.check_id), ref, now, delivered)
            st.checks[result.check_id] = cs
            events.append(new_event(EV_WATCHDOG_ALERT_SENT, {
                "check_id": result.check_id, "alert_ref": ref, "kind": kind,
                "consecutive_failures": cs.failures, "detail": result.detail[:500],
                "delivered": int(delivered)}))
            self.log("alert", "warning", check_id=result.check_id, kind=kind, alert_ref=ref,
                     delivered=delivered, detail=result.detail)
        summary.alerts_sent += 1

    def _send_resolved(self, entries: list[tuple[checks_mod.CheckResult, state.CheckState]],
                       how: str, now: float, events: list[dict[str, Any]],
                       summary: RunSummary) -> None:
        if not entries:
            return
        text = messages.render_resolved(
            [(r.check_id, r.title, old.first_failed_at) for r, old in entries], how, now)
        delivered = self.sender(text, ())
        for result, old in entries:
            down = int(now - old.first_failed_at) if old.first_failed_at is not None else 0
            events.append(new_event(EV_WATCHDOG_RESOLVED, {
                "check_id": result.check_id, "alert_ref": old.alert_ref or tokens.new_alert_ref(),
                "how": how, "down_s": max(0, down), "delivered": int(delivered)}))
            self.log("resolved", check_id=result.check_id, how=how, delivered=delivered)
        summary.resolved += len(entries)

    # ------------------------------------------------------------ presses
    def _ref_checks(self, st: state.WatchdogState, ref: str) -> list[str]:
        known = st.alerts.get(ref, {}).get("checks")
        if isinstance(known, list) and known:
            return [str(c) for c in known]
        return sorted(cid for cid, cs in st.checks.items() if cs.status == state.ALERTED)

    def _press_time(self, request: Mapping[str, Any], now: float) -> float:
        raw = request.get("occurred_at")
        if isinstance(raw, str):
            parsed = checks_mod.parse_ts(raw)
            if parsed is not None:
                return parsed
        return now

    def _handle_request(self, st: state.WatchdogState, request: Mapping[str, Any], now: float,
                        events: list[dict[str, Any]], summary: RunSummary) -> set[str]:
        st.request_cursor = max(st.request_cursor or 0, int(request["seq"]))
        ref = str(request.get("alert_ref", ""))
        action = request.get("action")
        ids = self._ref_checks(st, ref)
        self.log("press", action=action, alert_ref=ref, checks=",".join(ids),
                 actor=str(request.get("actor_id", "")))
        if action == WATCHDOG_ACTION_RECHECK:
            results = checks_mod.run_checks(self.cfg, self.probe, only=ids) if ids else []
            alerts, resolved, passed = [], [], []
            for r in results:
                old = st.check(r.check_id)
                cs, decision = state.recheck(old, r.ok, r.detail, now)
                st.checks[r.check_id] = cs
                if decision.action == "alert":
                    alerts.append((r, decision.kind))
                elif decision.action == "resolved":
                    resolved.append((r, old))
                elif decision.action == "passed":
                    passed.append(r.check_id)
            self._send_alert(st, alerts, now, events, summary)
            self._send_resolved(resolved, "recheck", now, events, summary)
            if passed or not results:
                self.sender(messages.render_passed(passed or ["(no check named by that alert)"]),
                            ())
            return {r.check_id for r in results}
        if action == WATCHDOG_ACTION_SNOOZE:
            until = self._press_time(request, now) + self.cfg.snooze_s
            if until <= now:
                self.log("press_stale", "warning", action=action, alert_ref=ref)
                return set()
            applied = []
            for cid in ids:
                cs, ok = state.snooze(st.check(cid), until)
                if ok:
                    st.checks[cid] = cs
                    applied.append(cid)
            if not applied:
                self.sender(messages.render_nothing_to_snooze(), ())
                return set()
            delivered = self.sender(messages.render_snoozed(applied, until), ())
            for cid in applied:
                events.append(new_event(EV_WATCHDOG_SNOOZED, {
                    "check_id": cid, "alert_ref": st.check(cid).alert_ref or ref,
                    "until": ledger_ts(until),
                    "requested_by": str(request.get("actor_id", ""))[:128],
                    "delivered": int(delivered)}))
            return set()
        self.log("press_unknown_action", "error", action=str(action))
        return set()

    # ------------------------------------------------------------ run
    def run(self) -> RunSummary:
        now = self.clock()
        summary = RunSummary()
        st, note = state.load_state(self.state_file, now)
        if note:
            self.log("state_reset", "error", note=note)
        events: list[dict[str, Any]] = []
        synced = self._sync(st)
        summary.sync_ok = synced is not None
        handled: set[str] = set()
        for request in (synced.requests if synced else []):
            handled |= self._handle_request(st, request, now, events, summary)

        results = checks_mod.run_checks(self.cfg, self.probe)
        current = {r.check_id for r in results if not r.skipped}
        for cid in list(st.checks):
            if cid not in current:
                self.log("check_retired", check_id=cid, status=st.checks[cid].status)
                del st.checks[cid]
        alerts: list[tuple[checks_mod.CheckResult, str]] = []
        resolved: list[tuple[checks_mod.CheckResult, state.CheckState]] = []
        for r in results:
            if r.skipped:
                continue
            summary.checks += 1
            if r.check_id in handled:
                continue
            old = st.check(r.check_id)
            cs, decision = state.observe(old, r.ok, r.detail, now, self.policy)
            st.checks[r.check_id] = cs
            if decision.action == "alert":
                alerts.append((r, decision.kind))
            elif decision.action == "resolved":
                resolved.append((r, old))
        self._send_alert(st, alerts, now, events, summary)
        self._send_resolved(resolved, "auto", now, events, summary)

        if events:
            self.spool.append(events)
            if summary.sync_ok:
                self._sync(st, extra_requests=False)
        st.last_run_at = now
        st.prune(now)
        state.save_state(self.state_file, st)
        summary.failing = sorted(c for c, cs in st.checks.items() if cs.status != state.OK)
        summary.undelivered = sorted(c for c, cs in st.checks.items() if cs.undelivered)
        summary.spool_pending = self.spool.pending()
        self.write_status(now, summary)
        self.log("run_done", checks=summary.checks, failing=",".join(summary.failing),
                 alerts_sent=summary.alerts_sent, resolved=summary.resolved,
                 sync_ok=summary.sync_ok, spool_pending=summary.spool_pending)
        return summary

    def write_status(self, now: float, summary: RunSummary) -> None:
        """The public status the dead-man check reads: run time and check IDs only, no detail text."""
        body = {"version": STATUS_VERSION, "host": "reflex", "last_run_at": ledger_ts(now),
                "checks": summary.checks, "failing": summary.failing,
                "undelivered": summary.undelivered, "sync_ok": summary.sync_ok,
                "spool_pending": summary.spool_pending}
        try:
            state.atomic_write(self.cfg.status_file, json.dumps(body, sort_keys=True) + "\n",
                               0o644)
        except OSError as exc:
            self.log("status_write_failed", "error", error=type(exc).__name__)


def main(argv: Sequence[str] | None = None, *, owner_uid: int = 0) -> int:
    parser = argparse.ArgumentParser(prog="reflex-watchdog",
                                     description="Reflex uptime watchdog: one run")
    parser.add_argument("--watchdog-env", type=Path, default=config_mod.WATCHDOG_ENV)
    parser.add_argument("--reflex-env", type=Path, default=config_mod.REFLEX_ENV)
    args = parser.parse_args(argv)
    log = JsonLog(sys.stdout)
    try:
        cfg = config_mod.load(args.watchdog_env, args.reflex_env)
        check_state_dir(cfg.state_dir, owner_uid)
    except config_mod.WatchdogConfigError as exc:
        log("config_error", "error", error=str(exc))
        return EX_CONFIG
    lock_fd = os.open(cfg.state_dir / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log("busy", note="another run holds the lock")
            return EX_OK
        probe = checks_mod.Probe(cfg.probe_timeout_s)
        watchdog = Watchdog(cfg, probe, sender=telegram_sender(cfg, log),
                            syncer=compose_syncer(cfg, probe), log=log)
        try:
            watchdog.run()
        except Exception as exc:  # noqa: BLE001 - one line, then exit 1; the dead-man sees the stale status
            log("run_failed", "error", error=type(exc).__name__)
            return EX_FAILED
        return EX_OK
    finally:
        os.close(lock_fd)


if __name__ == "__main__":
    sys.exit(main())
