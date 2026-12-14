"""The host watchdog run end to end against fakes: alert, buttons, resolve, snooze, spool (E-04)."""

from __future__ import annotations

import io
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from reflex.constants import (
    EV_WATCHDOG_ALERT_SENT,
    EV_WATCHDOG_RESOLVED,
    EV_WATCHDOG_SNOOZED,
)
from reflex.crypto.keyring import KeyringError
from reflex.watchdog import config as config_mod
from reflex.watchdog import host, tgsend, tokens
from reflex.watchdog.checks import CommandResult
from reflex.watchdog.spool import Spool
from watchdog_support import BOT_ID, CHAT_ID, FakeProbe, make_config, make_ring

T0 = 1_800_000_000.0


@dataclass
class FakeLedger:
    """What ``reflex watchdog sync`` does, in memory: idempotent on event_id."""

    events: dict[str, dict[str, Any]] = field(default_factory=dict)
    presses: list[dict[str, Any]] = field(default_factory=list)
    head: int = 100
    down: bool = False
    reject: set[str] = field(default_factory=set)
    calls: list[int] = field(default_factory=list)

    def __call__(self, records, after_seq):
        self.calls.append(after_seq)
        if self.down:
            raise host.SyncError("exit 1: database unavailable")
        result = host.SyncResult(head_seq=self.head)
        for r in records:
            eid = r["event_id"]
            if eid in self.reject:
                result.rejected[eid] = "schema"
                continue
            self.events.setdefault(eid, dict(r))
            result.done.add(eid)
        if after_seq >= 0:
            result.requests = [p for p in self.presses if p["seq"] > after_seq]
        return result

    def press(self, action: str, ref: str, at: str = "2027-01-15T08:05:00.000000Z") -> None:
        self.head += 1
        self.presses.append({"seq": self.head, "action": action, "alert_ref": ref,
                             "occurred_at": at, "actor_id": f"approver:{CHAT_ID}"})

    def of_type(self, event_type: str) -> list[dict[str, Any]]:
        return [e["payload"] for e in self.events.values() if e["event_type"] == event_type]


class Harness:
    def __init__(self, tmp: Path, **overrides: str) -> None:
        self.cfg = make_config(tmp, **overrides)
        self.probe = FakeProbe()
        self.probe.files[str(self.cfg.backup_status_file)] = json.dumps(
            {"ok": True, "finished_at": "2027-01-15T06:00:00.000000Z"})
        self.ledger = FakeLedger()
        self.sent: list[tuple[str, list[tuple[str, str]]]] = []
        self.deliver = True
        self.ring = make_ring("k1")
        self.ring_ok = True
        self.now = T0
        self.log_stream = io.StringIO()

    def _sender(self, text, buttons):
        self.sent.append((text, list(buttons)))
        return self.deliver

    def _ring(self):
        if not self.ring_ok:
            raise KeyringError("rollback_token_keyring: unreadable (FileNotFoundError)")
        return self.ring

    def run(self, advance: float = 60.0) -> host.RunSummary:
        self.now += advance
        self.probe.now_s = self.now
        wd = host.Watchdog(self.cfg, self.probe, sender=self._sender, syncer=self.ledger,
                           log=host.JsonLog(self.log_stream, lambda: self.now),
                           ring_loader=self._ring, clock=lambda: self.now)
        return wd.run()

    def status(self) -> dict[str, Any]:
        return json.loads(self.cfg.status_file.read_text())

    def last_ref(self) -> str:
        buttons = self.sent[-1][1]
        return tokens.parse(buttons[0][1]).alert_ref


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path)


def test_healthy_runs_send_nothing_and_write_status(h):
    s = h.run()
    assert s.checks == 16 and s.failing == [] and h.sent == []
    status = h.status()
    assert status == {"version": 1, "host": "reflex", "last_run_at": "2027-01-15T08:01:00.000000Z",
                      "checks": 16, "failing": [], "undelivered": [], "sync_ok": True,
                      "spool_pending": 0}
    assert oct(h.cfg.status_file.stat().st_mode & 0o777) == "0o644"
    assert oct((h.cfg.state_dir / "state.json").stat().st_mode & 0o777) == "0o600"
    for line in h.log_stream.getvalue().splitlines():
        json.loads(line)


def test_alert_after_two_failures_with_buttons_then_rate_limited(h):
    h.probe.netfilter_rc = 1
    h.run()
    assert h.sent == []
    h.run()
    assert len(h.sent) == 1
    text, buttons = h.sent[0]
    assert "[netfilter]" in text and "reflex-netfilter.sh apply" in text
    assert [b[0] for b in buttons] == ["Fixed, re-check now", "Snooze 1 h"]
    parsed = [tokens.parse(b[1]) for b in buttons]
    assert [p.action for p in parsed] == ["recheck", "snooze"]
    assert all(tokens.verify(h.ring, p, CHAT_ID) for p in parsed)
    assert not tokens.verify(h.ring, parsed[0], CHAT_ID + 1)
    assert all(len(b[1].encode()) <= 64 for b in buttons)
    for _ in range(28):            # 28 more minutes: still within 30 min of the alert
        h.run()
    assert len(h.sent) == 1
    h.run(advance=120)              # 30 min passed: one repeat
    assert len(h.sent) == 2 and h.sent[1][0].startswith("Reflex watchdog: STILL DOWN")
    alerts = h.ledger.of_type(EV_WATCHDOG_ALERT_SENT)
    assert [a["kind"] for a in alerts] == ["alert", "realert"]
    assert alerts[0]["consecutive_failures"] == 2 and alerts[0]["delivered"] == 1
    assert h.status()["failing"] == ["netfilter"]


def test_auto_resolution_sends_resolved_and_ledgers_it(h):
    h.probe.netfilter_rc = 1
    h.run()
    h.run()
    ref = h.last_ref()
    h.probe.netfilter_rc = 0
    h.run()
    assert h.sent[-1][0].splitlines()[-1].startswith("Resolved: netfilter (")
    assert h.sent[-1][1] == []
    resolved = h.ledger.of_type(EV_WATCHDOG_RESOLVED)
    assert resolved == [{"check_id": "netfilter", "alert_ref": ref, "how": "auto", "down_s": 120,
                         "delivered": 1, "event_id": resolved[0]["event_id"]}]
    assert h.status()["failing"] == []


def test_one_failure_then_pass_sends_nothing(h):
    h.probe.netfilter_rc = 1
    h.run()
    h.probe.netfilter_rc = 0
    h.run()
    assert h.sent == [] and h.ledger.events == {}


def test_grouped_alert_for_checks_failing_together(h):
    h.probe.compose_rc = 1
    h.run()
    h.run()
    assert len(h.sent) == 1
    text = h.sent[0][0]
    for svc in ("db", "reflex-worker", "migrate"):
        assert f"[compose-{svc}]" in text
    refs = {a["alert_ref"] for a in h.ledger.of_type(EV_WATCHDOG_ALERT_SENT)}
    assert refs == {h.last_ref()}


def test_recheck_press_resolves_only_when_the_check_passes(h):
    h.probe.netfilter_rc = 1
    h.run()
    h.run()
    ref = h.last_ref()
    h.ledger.press("recheck", ref)
    h.run()                          # still failing: re-alert at once despite the rate limit
    assert len(h.sent) == 2
    assert "STILL DOWN after your re-check" in h.sent[1][0]
    new_ref = h.last_ref()
    assert new_ref != ref
    h.probe.netfilter_rc = 0
    h.ledger.press("recheck", new_ref)
    h.run()
    assert h.sent[-1][0].startswith("Reflex watchdog: Resolved after your re-check")
    resolved = h.ledger.of_type(EV_WATCHDOG_RESOLVED)
    assert [(r["how"], r["alert_ref"]) for r in resolved] == [("recheck", new_ref)]
    kinds = [a["kind"] for a in h.ledger.of_type(EV_WATCHDOG_ALERT_SENT)]
    assert kinds == ["alert", "recheck_failed"]


def test_recheck_of_an_already_recovered_check_says_passed(h):
    h.probe.netfilter_rc = 1
    h.run()
    h.run()
    ref = h.last_ref()
    h.probe.netfilter_rc = 0
    h.run()                          # auto-resolved
    h.ledger.press("recheck", ref)
    h.run()
    assert "re-check passed, nothing was failing: netfilter" in h.sent[-1][0]


def test_snooze_suppresses_until_expiry_then_alerts(h):
    h.probe.netfilter_rc = 1
    h.run()
    h.run()                          # alert at T0+120 (08:02)
    h.ledger.press("snooze", h.last_ref(), at="2027-01-15T08:02:30.000000Z")
    h.run()
    assert "snoozed until 2027-01-15 09:02 UTC: netfilter" in h.sent[-1][0]
    snoozed = h.ledger.of_type(EV_WATCHDOG_SNOOZED)
    assert snoozed[0]["until"] == "2027-01-15T09:02:30.000000Z"
    assert snoozed[0]["requested_by"] == f"approver:{CHAT_ID}"
    count = len(h.sent)
    for _ in range(58):
        h.run()                      # past the 30 min realert, still snoozed
    assert len(h.sent) == count
    h.run(advance=120)               # 09:03:00: snooze over
    assert len(h.sent) == count + 1 and "snooze ended" in h.sent[-1][0]


def test_snooze_of_a_recovered_alert_says_nothing_to_snooze(h):
    h.probe.netfilter_rc = 1
    h.run()
    h.run()
    ref = h.last_ref()
    h.probe.netfilter_rc = 0
    h.run()
    h.ledger.press("snooze", ref)
    h.run()
    assert "nothing to snooze" in h.sent[-1][0]
    assert h.ledger.of_type(EV_WATCHDOG_SNOOZED) == []


def test_first_contact_ignores_presses_recorded_before(h):
    h.ledger.press("recheck", "AAAAAAAAAAAAAAAA")
    h.run()
    assert h.ledger.calls == [-1]
    state = json.loads((h.cfg.state_dir / "state.json").read_text())
    assert state["request_cursor"] == h.ledger.head
    h.run()
    assert h.ledger.calls[-1] == h.ledger.head and h.sent == []


def test_database_down_keeps_spool_then_flushes_once(h):
    h.ledger.down = True
    h.probe.netfilter_rc = 1
    h.run()
    h.run()
    assert len(h.sent) == 1
    spool = Spool(h.cfg.state_dir / "spool.jsonl")
    assert spool.pending() == 1
    assert h.status()["sync_ok"] is False and h.status()["spool_pending"] == 1
    h.ledger.down = False
    h.run()
    assert spool.pending() == 0 and len(h.ledger.events) == 1
    h.run()
    assert len(h.ledger.events) == 1


def test_rejected_events_move_aside_not_retried(h):
    h.probe.netfilter_rc = 1
    h.run()
    h.ledger.down = True
    h.run()
    spool = Spool(h.cfg.state_dir / "spool.jsonl")
    eid = spool.read()[0]["event_id"]
    h.ledger.down = False
    h.ledger.reject = {eid}
    h.run()
    assert spool.pending() == 0
    assert eid in spool.rejected_path.read_text()
    assert '"spool_event_rejected"' in h.log_stream.getvalue()


def test_undelivered_alert_is_retried_next_run_and_reported(h):
    h.deliver = False
    h.probe.netfilter_rc = 1
    h.run()
    h.run()
    assert h.status()["undelivered"] == ["netfilter"]
    h.deliver = True
    h.run()
    assert len(h.sent) == 2
    assert h.status()["undelivered"] == []
    assert [a["delivered"] for a in h.ledger.of_type(EV_WATCHDOG_ALERT_SENT)] == [0, 1]


def test_alert_without_callback_key_has_no_buttons(h):
    h.ring_ok = False
    h.probe.netfilter_rc = 1
    h.run()
    h.run()
    text, buttons = h.sent[0]
    assert buttons == [] and "Buttons unavailable" in text
    assert '"callback_key_unavailable"' in h.log_stream.getvalue()


def test_retired_check_is_dropped_from_state(tmp_path):
    h = Harness(tmp_path, WATCHDOG_ENGINE_CHECK_ENABLED="1", WATCHDOG_ENGINE_ADDR="100.64.0.20:8471")
    h.probe.tcp_error = "TimeoutError"
    h.run()
    h.run()
    assert h.status()["failing"] == ["engine-listener"]
    h.cfg = make_config(tmp_path)
    h.run()
    assert h.status()["failing"] == [] and '"check_retired"' in h.log_stream.getvalue()


def test_corrupt_state_file_is_moved_aside(h):
    (h.cfg.state_dir / "state.json").write_text("{not json")
    h.run()
    assert list(h.cfg.state_dir.glob("state.json.corrupt-*"))
    assert '"state_reset"' in h.log_stream.getvalue()


def test_logs_never_carry_the_token_or_ring(h, tmp_path):
    h.probe.netfilter_rc = 1
    h.run()
    h.run()
    log = h.log_stream.getvalue()
    for kid in ("k1",):
        assert h.ring.get(kid).decode() not in log
    assert h.ring.get("k1").decode() not in (h.cfg.state_dir / "state.json").read_text()


# ------------------------------------------------------------------ sync parsing
def test_parse_sync_output():
    doc = {"appended": ["a"], "present": ["b"], "rejected": [{"event_id": "c", "error": "bad"}],
           "requests": [{"seq": 5}, {"seq": "x"}], "head_seq": 9}
    r = host.parse_sync_output("noise\n" + json.dumps(doc) + "\n")
    assert r.done == {"a", "b"} and r.rejected == {"c": "bad"} and r.requests == [{"seq": 5}]
    for bad in ("", "nope", json.dumps({"appended": []})):
        with pytest.raises(host.SyncError):
            host.parse_sync_output(bad)


def test_compose_syncer_runs_the_cli_in_the_worker(tmp_path):
    cfg = make_config(tmp_path)
    seen = {}

    class P:
        def run(self, argv, *, timeout=None, stdin=None):
            seen.update(argv=argv, stdin=stdin, timeout=timeout)
            return CommandResult(0, json.dumps({"head_seq": 3}) + "\n", "")

    result = host.compose_syncer(cfg, P())([{"event_id": "e"}], 7)
    assert result.head_seq == 3
    assert seen["argv"] == [*cfg.compose_argv, "exec", "-T", "reflex-worker", "reflex",
                            "watchdog", "sync", "--after-seq", "7"]
    assert seen["argv"][:3] == ["/usr/bin/docker", "compose", "-p"]
    assert seen["stdin"] == '{"event_id":"e"}\n'

    class Fail:
        def run(self, argv, *, timeout=None, stdin=None):
            return CommandResult(1, "", "boom")

    with pytest.raises(host.SyncError, match="exit 1: boom"):
        host.compose_syncer(cfg, Fail())([], -1)


# ------------------------------------------------------------------ telegram send
TOKEN = f"{BOT_ID}:" + "A" * 35


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_send_message_body_and_result():
    captured = {}

    def opener(request, timeout):
        captured.update(url=request.full_url, body=json.loads(request.data), timeout=timeout,
                        method=request.get_method())
        return FakeResponse(json.dumps({"ok": True, "result": {"message_id": 42}}).encode())

    mid = tgsend.send_message("https://api.telegram.org", TOKEN, CHAT_ID, "hello",
                              [("Fixed, re-check now", "wd1:r:x")], opener=opener)
    assert mid == 42
    assert captured["url"].endswith("/sendMessage") and captured["method"] == "POST"
    assert captured["body"] == {
        "chat_id": CHAT_ID, "text": "hello", "disable_web_page_preview": True,
        "reply_markup": {"inline_keyboard": [[{"text": "Fixed, re-check now",
                                               "callback_data": "wd1:r:x"}]]}}


@pytest.mark.parametrize("behaviour", ["http", "transport", "not_ok", "no_id"])
def test_send_message_errors_never_carry_the_token(behaviour):
    import urllib.error

    def opener(request, timeout):
        if behaviour == "http":
            raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {},
                                         io.BytesIO(b'{"description":"Unauthorized"}'))
        if behaviour == "transport":
            raise urllib.error.URLError(f"cannot reach {request.full_url}")
        if behaviour == "not_ok":
            return FakeResponse(b'{"ok":false,"description":"chat not found"}')
        return FakeResponse(b'{"ok":true,"result":{}}')

    with pytest.raises(tgsend.TelegramSendError) as info:
        tgsend.send_message("https://api.telegram.org", TOKEN, CHAT_ID, "x", opener=opener)
    assert TOKEN not in str(info.value) and "A" * 30 not in str(info.value)
    # No chained exception (whose text would hold the URL with the token) is ever shown.
    assert info.value.__cause__ is None
    assert info.value.__context__ is None or info.value.__suppress_context__


def test_read_token(tmp_path):
    path = tmp_path / "telegram_bot_token"
    with pytest.raises(tgsend.TelegramSendError, match="unreadable"):
        tgsend.read_token(path, BOT_ID)
    path.write_text(TOKEN + "\n")
    assert tgsend.read_token(path, BOT_ID) == TOKEN
    with pytest.raises(tgsend.TelegramSendError, match="another bot"):
        tgsend.read_token(path, BOT_ID + 1)
    path.write_text("garbage")
    with pytest.raises(tgsend.TelegramSendError, match="malformed") as info:
        tgsend.read_token(path, BOT_ID)
    assert "garbage" not in str(info.value)


def test_telegram_sender_logs_failures_without_secrets(tmp_path):
    cfg = make_config(tmp_path)
    cfg.token_file.write_text(f"{BOT_ID + 1}:" + "B" * 35)
    stream = io.StringIO()
    assert host.telegram_sender(cfg, host.JsonLog(stream))("x", ()) is False
    assert "another bot" in stream.getvalue() and "B" * 30 not in stream.getvalue()
    off = make_config(tmp_path, WATCHDOG_TELEGRAM_ENABLED="0")
    assert host.telegram_sender(off, host.JsonLog(stream))("x", ()) is False


# ------------------------------------------------------------------ config, main
def test_config_rejects_unknown_and_invalid(tmp_path):
    with pytest.raises(config_mod.WatchdogConfigError, match="unknown watchdog setting"):
        make_config(tmp_path, WATCHDOG_TYPO="1")
    for key, value in (("WATCHDOG_ALERT_AFTER", "0"), ("WATCHDOG_ENGINE_CHECK_ENABLED", "yes"),
                       ("WATCHDOG_STATE_DIR", "relative"), ("WATCHDOG_MESH_IP", "300.1.1.1"),
                       ("WATCHDOG_SERVICES", "db;rm"), ("WATCHDOG_REALERT_S", "10")):
        with pytest.raises(config_mod.WatchdogConfigError):
            make_config(tmp_path, **{key: value})
    with pytest.raises(config_mod.WatchdogConfigError, match="https"):
        config_mod.build_config({}, {"REFLEX_TELEGRAM_BOT_ID": "1",
                                     "REFLEX_TELEGRAM_APPROVAL_CHAT_ID": "2",
                                     "REFLEX_TELEGRAM_API_BASE": "http://evil.example"})
    with pytest.raises(config_mod.WatchdogConfigError, match="duplicate"):
        config_mod.parse_env_text("A=1\nA=2\n", name="x")


def test_shipped_env_file_parses_with_defaults():
    root = Path(__file__).resolve().parents[2]
    values = config_mod.read_env_file(root / "deploy" / "reflex-host" / "watchdog.env.example")
    reflex = config_mod.read_env_file(root / "deploy" / "reflex-host" / "reflex.env.example")
    cfg = config_mod.build_config(values, reflex)
    assert cfg.alert_after == 2 and cfg.realert_s == 1800 and cfg.snooze_s == 3600
    assert cfg.engine_check_enabled is False and cfg.engine_addr == ("100.64.0.20", 8471)
    assert cfg.test_agent_container in ("", "reflex-test-agent")  # set once CH-04 runs the agent (WP-24)
    assert cfg.approval_chat_id == CHAT_ID and cfg.telegram_bot_id == BOT_ID


def test_check_state_dir(tmp_path):
    uid = os.getuid()
    d = tmp_path / "s"
    d.mkdir(mode=0o700)
    host.check_state_dir(d, uid)
    with pytest.raises(config_mod.WatchdogConfigError, match="owned by uid"):
        host.check_state_dir(d, uid + 1)
    d.chmod(0o750)
    with pytest.raises(config_mod.WatchdogConfigError, match="mode 0700"):
        host.check_state_dir(d, uid)
    with pytest.raises(config_mod.WatchdogConfigError):
        host.check_state_dir(tmp_path / "missing", uid)


def test_main_exits_78_on_bad_config(tmp_path, capsys):
    env = tmp_path / "watchdog.env"
    env.write_text("WATCHDOG_NOPE=1\n")
    reflex = tmp_path / "reflex.env"
    reflex.write_text("REFLEX_TELEGRAM_BOT_ID=1\n")
    assert host.main(["--watchdog-env", str(env), "--reflex-env", str(reflex)]) == 78
    line = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert line["event"] == "config_error" and line["level"] == "error"


def test_main_exits_78_on_open_state_dir(tmp_path, capsys):
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o755)
    env = tmp_path / "watchdog.env"
    env.write_text(f"WATCHDOG_STATE_DIR={state_dir}\n")
    reflex = tmp_path / "reflex.env"
    reflex.write_text("REFLEX_TELEGRAM_BOT_ID=1\nREFLEX_TELEGRAM_APPROVAL_CHAT_ID=2\n"
                      "REFLEX_TELEGRAM_API_BASE=https://api.telegram.org\n")
    assert host.main(["--watchdog-env", str(env), "--reflex-env", str(reflex)],
                     owner_uid=os.getuid()) == 78
