"""The dead-man host's check of the Reflex host and its watchdog (deploy/deadman/reflex-deadman.py, erratum E-04)."""

from __future__ import annotations

import importlib.util
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "deploy" / "deadman" / "reflex-deadman.py"
NOW = 1_800_000_000.0


def _load():
    spec = importlib.util.spec_from_file_location("reflex_deadman", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["reflex_deadman"] = module
    spec.loader.exec_module(module)
    return module


dm = _load()


@dataclass
class FakeProbe:
    tcp_error: str | None = None
    status_error: str | None = None
    status_doc: dict | str = field(default_factory=lambda: {
        "version": 1, "host": "reflex", "last_run_at": "2027-01-15T07:59:30.000000Z", "checks": 16,
        "failing": [], "undelivered": [], "sync_ok": True, "spool_pending": 0})
    livez_error: str | None = None

    def tcp(self, host, port):
        return self.tcp_error

    def status(self):
        if self.status_error:
            return self.status_error, ""
        doc = self.status_doc
        return None, doc if isinstance(doc, str) else json.dumps(doc)

    def livez(self, url):
        return self.livez_error


class Notes:
    def __init__(self) -> None:
        self.sent: list[tuple[str, str, str]] = []
        self.deliver = True

    def __call__(self, level, message, detail):
        self.sent.append((level, message, detail))
        return self.deliver


# Site settings of the dead-man host (deploy/deadman/deadman.env.example).
SITE = {"DEADMAN_REFLEX_MESH_IP": "100.64.0.10", "DEADMAN_SSH_PORT": "2222",
        "DEADMAN_TELEGRAM_BOT_ID": "1000000003"}


@pytest.fixture
def cfg(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    return dm.build_config({**SITE, "DEADMAN_STATE_DIR": str(state)})


def _ids(results):
    return [(r.check_id, r.ok) for r in results]


def test_all_healthy(cfg):
    results = dm.run_checks(cfg, FakeProbe(), NOW)
    assert _ids(results) == [("reflex-mesh-ssh", True), ("reflex-watchdog-status", True),
                             ("reflex-watchdog-fresh", True), ("reflex-watchdog-telegram", True)]


def test_unreachable_skips_the_rest_and_alerts_after_two_runs(cfg, capsys):
    probe, notes = FakeProbe(tcp_error="TimeoutError"), Notes()
    assert _ids(dm.run_checks(cfg, probe, NOW)) == [("reflex-mesh-ssh", False)]
    dm.run(cfg, probe, notes, NOW)
    assert notes.sent == []
    dm.run(cfg, probe, notes, NOW + 300)
    level, headline, detail = notes.sent[0]
    assert (level, headline) == ("critical", "Reflex dead-man: Reflex host unreachable")
    assert ("[reflex-mesh-ssh] Reflex host 100.64.0.10:2222 unreachable over the mesh (TimeoutError)"
            in detail)
    assert "1. On the dead-man host, as root: netbird status -d" in detail
    for line in capsys.readouterr().out.splitlines():
        json.loads(line)


def test_rate_limit_and_recovery(cfg):
    probe, notes = FakeProbe(tcp_error="TimeoutError"), Notes()
    for i in range(14):                         # 70 min of runs every 5 min
        dm.run(cfg, probe, notes, NOW + 300 * i)
    # alert at run 2 (t=300), repeat once the hour passed (t=3900)
    assert [n[1] for n in notes.sent].count("Reflex dead-man: Reflex host unreachable") == 2
    probe.tcp_error = None
    dm.run(cfg, probe, notes, NOW + 300 * 14)
    assert notes.sent[-1] == ("success", "Reflex dead-man: Reflex host RECOVERED",
                              "Recovered: reflex-mesh-ssh")


def test_undelivered_alert_is_retried_next_run(cfg):
    probe, notes = FakeProbe(tcp_error="ConnectionRefusedError"), Notes()
    notes.deliver = False
    dm.run(cfg, probe, notes, NOW)
    dm.run(cfg, probe, notes, NOW + 300)
    assert len(notes.sent) == 1
    notes.deliver = True
    dm.run(cfg, probe, notes, NOW + 600)
    assert len(notes.sent) == 2
    dm.run(cfg, probe, notes, NOW + 900)
    assert len(notes.sent) == 2


@pytest.mark.parametrize("probe,check_id,needle", [
    (FakeProbe(status_error="ssh exit 255: Permission denied (publickey)"),
     "reflex-watchdog-status", "Permission denied"),
    (FakeProbe(status_doc="not json"), "reflex-watchdog-status", "status is not JSON"),
    (FakeProbe(status_doc={"last_run_at": "2027-01-15T07:50:00.000000Z"}), "reflex-watchdog-fresh",
     "last ran 600 s ago (limit 300 s)"),
    (FakeProbe(status_doc={"failing": []}), "reflex-watchdog-fresh", "last ran never"),
    (FakeProbe(status_doc={"last_run_at": "2027-01-15T07:59:30.000000Z",
                           "failing": ["netfilter"], "undelivered": ["netfilter"]}),
     "reflex-watchdog-telegram", "could not deliver its alert(s) for: netfilter"),
])
def test_watchdog_problems(cfg, probe, check_id, needle):
    results = dm.run_checks(cfg, probe, NOW)
    bad = [r for r in results if not r.ok]
    assert [r.check_id for r in bad] == [check_id]
    assert needle in bad[0].problem and bad[0].fix


def test_watchdog_problem_headline(cfg):
    probe, notes = FakeProbe(status_doc={"last_run_at": "2027-01-15T07:00:00.000000Z"}), Notes()
    dm.run(cfg, probe, notes, NOW)
    dm.run(cfg, probe, notes, NOW + 300)
    assert notes.sent[0][1] == "Reflex dead-man: Reflex host watchdog problem"
    assert "systemctl enable --now reflex-watchdog.timer" in notes.sent[0][2]


def test_optional_livez(tmp_path):
    cfg = dm.build_config({**SITE, "DEADMAN_STATE_DIR": str(tmp_path),
                           "DEADMAN_LIVEZ_URL": "http://100.64.0.10:8470/livez"})
    results = dm.run_checks(cfg, FakeProbe(livez_error="HTTP 503"), NOW)
    assert results[-1].check_id == "reflex-livez" and not results[-1].ok
    assert "HTTP 503" in results[-1].problem


def test_config_validation(tmp_path):
    with pytest.raises(dm.DeadmanConfigError, match="unknown"):
        dm.build_config({**SITE, "DEADMAN_TYPO": "1"})
    for key, value in (("DEADMAN_SSH_PORT", "0"), ("DEADMAN_REFLEX_MESH_IP", "reflex-host"),
                       ("DEADMAN_SSH_USER", "Root;x"), ("DEADMAN_LIVEZ_URL", "https://x/y"),
                       ("DEADMAN_STATE_DIR", "relative"), ("DEADMAN_REALERT_S", "1")):
        with pytest.raises(dm.DeadmanConfigError):
            dm.build_config({**SITE, key: value})
    shipped = dm.parse_env((ROOT / "deploy" / "deadman" / "deadman.env.example").read_text())
    cfg = dm.build_config(shipped)
    assert cfg.mesh_ip == "100.64.0.10" and cfg.ssh_port == 22
    assert cfg.alert_after == 2 and cfg.realert_s == 3600


def test_main_exits_78_on_bad_config(tmp_path, capsys):
    path = tmp_path / "deadman.env"
    path.write_text("DEADMAN_NOPE=1\n")
    assert dm.main([str(path)]) == 78
    assert json.loads(capsys.readouterr().out.splitlines()[-1])["event"] == "config_error"


# ---- direct Telegram Bot API notifier (erratum E-08) ---------------------------------------
# A fake, token-shaped value for bot 1000000003 (the shipped DEADMAN_TELEGRAM_BOT_ID).
FAKE_TOKEN = "1000000003:" + "AAfakeFAKEfake0123456789_-abcdefghij"
CHAT = "1000000002"


class FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status, self._body = status, body

    def read(self, n: int = -1) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeOpener:
    """Records requests; answers with ``reply`` (a FakeResponse or an exception to raise)."""

    def __init__(self, reply) -> None:
        self.reply = reply
        self.requests: list = []

    def __call__(self, request, timeout):
        self.requests.append(request)
        if isinstance(self.reply, BaseException):
            raise self.reply
        return self.reply


def _ok(message_id=42) -> FakeResponse:
    return FakeResponse(200, json.dumps({"ok": True, "result": {"message_id": message_id}})
                        .encode())


def _tg_cfg(tmp_path, token=FAKE_TOKEN, chat=CHAT):
    notify_env = tmp_path / "notify.env"
    notify_env.write_text(f"TELEGRAM_BOT_TOKEN={token}\nTELEGRAM_CHAT_ID={chat}\n")
    return dm.build_config({**SITE, "DEADMAN_STATE_DIR": str(tmp_path),
                            "DEADMAN_NOTIFY_CONFIG": str(notify_env)})


def test_telegram_notifier_posts_sendmessage_and_counts_a_message_id(tmp_path, capsys):
    opener = FakeOpener(_ok())
    assert dm.telegram_notifier(_tg_cfg(tmp_path), opener)("critical", "head", "body") is True
    (req,) = opener.requests
    assert req.get_method() == "POST"
    assert req.full_url == f"https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage"
    body = json.loads(req.data)
    assert body["chat_id"] == int(CHAT) and body["text"] == "CRITICAL: head\n\nbody"
    assert set(body) == {"chat_id", "text", "disable_web_page_preview"}   # plain text, no buttons
    out = capsys.readouterr().out
    assert '"notify_sent"' in out and FAKE_TOKEN not in out


@pytest.mark.parametrize("reply", [
    FakeResponse(200, b'{"ok": false, "description": "Bad Request: chat not found"}'),
    FakeResponse(200, b'{"ok": true, "result": {}}'),                 # no message_id
    FakeResponse(200, b'{"ok": true, "result": {"message_id": true}}'),
    FakeResponse(200, b"<html>not json</html>"),
    FakeResponse(201, b'{"ok": true, "result": {"message_id": 1}}'),  # only 200 counts
])
def test_telegram_notifier_needs_200_ok_and_message_id(tmp_path, reply):
    assert dm.telegram_notifier(_tg_cfg(tmp_path), FakeOpener(reply))("critical", "m", "d") is False


def test_telegram_notifier_refuses_bad_notify_config(tmp_path):
    opener = FakeOpener(_ok())
    other_bot = "1234567890:" + "B" * 35
    for token, chat in ((other_bot, CHAT), ("not-a-token", CHAT), (FAKE_TOKEN, "@marc")):
        assert dm.telegram_notifier(_tg_cfg(tmp_path, token, chat), opener)("c", "m", "d") is False
    cfg = dm.build_config({**SITE, "DEADMAN_STATE_DIR": str(tmp_path),
                           "DEADMAN_NOTIFY_CONFIG": str(tmp_path / "missing.env")})
    assert dm.telegram_notifier(cfg, opener)("c", "m", "d") is False
    assert opener.requests == []        # nothing is sent on a bad config


def test_token_never_reaches_logs_or_exception_text(tmp_path, capsys):
    """The token and the bot URL are redacted from every failure the notifier can log."""
    import io
    import urllib.error

    url = f"https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage"
    echo = json.dumps({"ok": False, "description": f"Unauthorized {FAKE_TOKEN} at {url}"}).encode()
    failures = [
        urllib.error.HTTPError(url, 401, f"Unauthorized {url}", {}, io.BytesIO(echo)),
        urllib.error.URLError(f"cannot reach {url}"),
        OSError(f"connect {url} failed"),
        RuntimeError(f"surprise {FAKE_TOKEN}"),
        FakeResponse(200, echo),
    ]
    cfg = _tg_cfg(tmp_path)
    for reply in failures:
        assert dm.telegram_notifier(cfg, FakeOpener(reply))("critical", "m", "d") is False
        with pytest.raises(Exception) as info:   # the raw sender's exception text, too
            dm.send_telegram(FAKE_TOKEN, CHAT, "t", 1, opener=FakeOpener(reply))
        assert FAKE_TOKEN not in str(info.value) and "/bot1000000003" not in str(info.value)
        assert info.value.__cause__ is None          # no chained original carrying the URL
        assert info.value.__context__ is None or info.value.__suppress_context__
    out = capsys.readouterr().out
    assert out.count('"notify_failed"') == len(failures)
    assert FAKE_TOKEN not in out and FAKE_TOKEN.split(":")[1] not in out
    assert "/bot1000000003" not in out
    assert (dm.redact(f"x {url} y", FAKE_TOKEN)
            == "x https://api.telegram.org/bot<redacted>/sendMessage y")


def test_run_retries_until_telegram_proves_delivery(tmp_path):
    """The E-04 retry rule holds with the real notifier: a refused send is resent next run."""
    cfg = _tg_cfg(tmp_path)
    probe = FakeProbe(tcp_error="TimeoutError")
    refused = FakeOpener(FakeResponse(200, b'{"ok": false, "description": "Too Many Requests"}'))
    dm.run(cfg, probe, dm.telegram_notifier(cfg, refused), NOW)
    dm.run(cfg, probe, dm.telegram_notifier(cfg, refused), NOW + 300)
    assert len(refused.requests) == 1
    good = FakeOpener(_ok())
    dm.run(cfg, probe, dm.telegram_notifier(cfg, good), NOW + 600)
    dm.run(cfg, probe, dm.telegram_notifier(cfg, good), NOW + 900)
    assert len(good.requests) == 1       # delivered once, then rate-limited


def test_no_subprocess_or_token_in_argv_on_the_notify_path():
    text = SCRIPT.read_text()
    notify_src = text[text.index("class NotifyError"):text.index("def log(event")]
    assert "subprocess" not in notify_src and "notify-telegram" not in text
