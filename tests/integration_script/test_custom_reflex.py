"""AT-055 L: custom-reflex delivery, spool, drain, dead letter, flock and time budget.

Spec 9.1-9.4, 5.4.1 [REQ-WAZ-001, REQ-WAZ-004, REQ-WAZ-005, REQ-CISO-034]. Every
case runs the shipped ``wazuh/integrations/custom-reflex.py`` (only its path and
address constants rewritten) as a subprocess under CPython 3.10, the manager's
interpreter, against a loopback mock that verifies each request with Reflex's own
intake verifier. Keys are generated at test time; the only fixed key is the public
unit vector ``tests/fixtures/intake_mac_vector.json``.
"""

from __future__ import annotations

import base64
import copy
import importlib.util
import json
import re
import secrets
import stat
import time
from pathlib import Path

import pytest
from cr_harness import ROOT, SCRIPT, WRAPPER, Env, MockReflex, build_script, compact, python310

pytestmark = [pytest.mark.at("AT-055")]

ALERT = json.loads((ROOT / "tests" / "fixtures" / "alerts" / "selftest_101470.json").read_text())
MAC_VECTOR = json.loads((ROOT / "tests" / "fixtures" / "intake_mac_vector.json").read_text())

# Spec 9.4 bounds (whole process wall time, interpreter start included).
SPOOL_BOUND_S = 3.5
DRAIN_BOUND_S = 6.0


def alert(n: int | str = 1, **extra) -> dict:
    a = copy.deepcopy(ALERT)
    a["id"] = f"1797174609.{n}" if isinstance(n, int) else n
    a.update(extra)
    return a


@pytest.fixture(scope="session")
def py310() -> str:
    try:
        return python310()
    except RuntimeError as exc:
        pytest.fail(str(exc))


@pytest.fixture
def make_env(tmp_path: Path, py310: str):
    """Factory: ``make_env(port=..., **constant overrides)`` -> Env (key file written)."""

    def make(port: int, **overrides) -> Env:
        root = tmp_path / f"env{len(list(tmp_path.iterdir()))}"
        (root / "etc").mkdir(parents=True)
        (root / "logs").mkdir()
        key = secrets.token_urlsafe(32)
        consts = {
            "URL_HOST": "127.0.0.1",
            "URL_PORT": port,
            "KEY_FILE": str(root / "etc" / "intake.key"),
            "QUEUE_DIR": str(root / "queue"),
            "LOG_FILE": str(root / "logs" / "integrations.log"),
            **overrides,
        }
        script = build_script(root, consts)
        env = Env(root=root, script=script, key_file=root / "etc" / "intake.key",
                  queue=root / "queue", log_file=root / "logs" / "integrations.log",
                  python=py310, key=key)
        env.write_key()
        return env

    return make


@pytest.fixture
def mock():
    servers: list[MockReflex] = []

    def make(key: str, **kw) -> MockReflex:
        server = MockReflex(key=key, **kw)
        servers.append(server)
        return server

    yield make
    for s in servers:
        s.close()


@pytest.fixture
def setup(make_env, mock):
    """An Env plus a MockReflex that knows its key: ``env, srv = setup(actions=[...])``."""

    def make(**kw):
        overrides = kw.pop("overrides", {})
        key = secrets.token_urlsafe(32)
        srv = mock(key, **kw)
        env = make_env(srv.port, **overrides)
        env.key = key
        env.write_key()
        return env, srv

    return make


def free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def load_module(path: Path):
    spec = importlib.util.spec_from_file_location("custom_reflex_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------- artefacts

def test_wrapper_matches_spec_9_1():
    text = WRAPPER.read_text(encoding="ascii")
    assert text.startswith("#!/bin/sh\n")
    assert ('exec "${WAZUH_PATH}/framework/python/bin/python3" -I '
            '"${WAZUH_PATH}/integrations/custom-reflex.py" "$@"') in text
    assert "WAZUH_PATH=/var/ossec" in text


def test_script_constants_match_spec_9_2():
    module = load_module(SCRIPT)
    assert (module.URL_HOST, module.URL_PORT, module.URL_PATH) == (
        "REFLEX_INTAKE_HOST", 8470, "/api/v1/intake/wazuh")
    assert (module.CONNECT_TIMEOUT, module.TOTAL_TIMEOUT) == (2.0, 3.0)
    assert (module.DRAIN_MAX_ALERTS, module.DRAIN_START_BUDGET, module.DRAIN_HARD_BUDGET) == (
        20, 2.0, 2.5)
    assert module.MAX_BODY == 262_144
    assert module.SPOOL_CAP == module.DEAD_LETTER_CAP == 52_428_800
    assert module.KEY_FILE == "/var/ossec/etc/reflex/intake.key"
    assert module.QUEUE_DIR == "/var/ossec/queue/reflex"
    assert module.LOG_FILE == "/var/ossec/logs/integrations.log"


def test_script_is_stdlib_only():
    imports = set(re.findall(r"^import (\S+)", SCRIPT.read_text(), re.MULTILINE))
    imports |= set(re.findall(r"^from (\S+) import", SCRIPT.read_text(), re.MULTILINE))
    allowed = {"time", "collections", "contextlib", "errno", "fcntl", "hashlib", "hmac",
               "http.client", "json", "os", "re", "signal", "sys"}
    assert imports <= allowed, imports - allowed
    # time.monotonic() is taken before any other import (elapsed_ms, spec 9.2).
    code = [line for line in SCRIPT.read_text().split('"""', 2)[2].splitlines() if line.strip()]
    assert code[0] == "import time"
    assert code[1].startswith("_T0 = time.monotonic()")


def test_integration_block_matches_spec_9_6():
    block = (ROOT / "wazuh" / "manager" / "integration-custom-reflex.xml").read_text()
    assert block == ("<integration>\n  <name>custom-reflex</name>\n  <level>10</level>\n"
                     "  <alert_format>json</alert_format>\n</integration>\n")
    for absent in ("api_key", "hook_url", "rule_id", "<group>"):
        assert absent not in block


def test_shared_mac_vector(py310, tmp_path):
    """The signer reproduces tests/fixtures/intake_mac_vector.json (spec 5.4.1) under 3.10."""
    probe = (
        "import base64, importlib.util, json, sys\n"
        "spec = importlib.util.spec_from_file_location('cr', sys.argv[1])\n"
        "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
        "v = json.load(open(sys.argv[2]))\n"
        "print(m.signature(v['key'].encode('ascii'), v['key_id'], v['timestamp'],"
        " base64.b64decode(v['body'])))\n"
    )
    import subprocess

    out = subprocess.run([py310, "-I", "-c", probe, str(SCRIPT),
                          str(ROOT / "tests" / "fixtures" / "intake_mac_vector.json")],
                         capture_output=True, text=True, check=True)
    assert out.stdout.strip() == MAC_VECTOR["expected_signature"]
    # And the same bytes verify with Reflex's verifier (the other half of the vector).
    from reflex.crypto import intake_mac, keyring

    ring = keyring.parse(f"v1;active=k1;k1={MAC_VECTOR['key']}")
    assert intake_mac.verify(ring, MAC_VECTOR["key_id"], MAC_VECTOR["timestamp"],
                             out.stdout.strip(), base64.b64decode(MAC_VECTOR["body"]),
                             float(MAC_VECTOR["timestamp"])) is None


# ---------------------------------------------------------- normal delivery

def test_delivery_202_signed_compact_body_and_log(setup):
    env, srv = setup()
    a = alert(1, rule={**ALERT["rule"], "description": "café ✓"})
    r = env.run(env.write_alert(a), "", "")
    assert r.returncode == 0 and r.stdout == "" and r.stderr == ""
    assert len(srv.received) == 1
    req = srv.received[0]
    assert req.verdict is None  # authentic under Reflex's own verifier
    assert (req.method, req.path) == ("POST", "/api/v1/intake/wazuh")
    assert req.body == compact(a)  # one line, ensure_ascii=False, UTF-8
    assert "café ✓".encode() in req.body
    assert req.headers["content-type"] == "application/json"
    assert req.headers["user-agent"] == "custom-reflex/1"
    assert req.headers["x-reflex-key-id"] == "k1"
    assert re.fullmatch(r"[0-9]{10}", req.headers["x-reflex-timestamp"])
    assert abs(int(req.headers["x-reflex-timestamp"]) - time.time()) < 5
    assert re.fullmatch(r"v1=[0-9a-f]{64}", req.headers["x-reflex-signature"])
    msgs = env.log_messages()
    assert msgs[0] == "alert 1797174609.1 sent to reflex: 202"
    assert re.fullmatch(r"drain delivered=0 dead_lettered=0 remaining=0 stopped=none "
                        r"elapsed_ms=\d+", msgs[1])
    assert env.spool_lines() == [] and env.dead_lines() == []


def test_nothing_secret_or_alert_body_in_log(setup):
    env, srv = setup(actions=[("status", 503)])
    env.run(env.write_alert(alert(2)))
    env.write_alert(alert(3), "b.json")
    srv.default = ("status", 202)
    env.run(env.root / "b.json")
    log = env.log_file.read_text()
    assert env.key not in log
    for req in srv.received:
        assert req.headers["x-reflex-signature"][3:] not in log
    assert ALERT["full_log"] not in log and "srcip" not in log


def test_rotation_new_kid_used_on_next_invocation(setup):
    """The key file is re-read on every invocation (spec 9.5): no restart for rotation."""
    env, srv = setup()
    env.run(env.write_alert(alert(1)))
    new = secrets.token_urlsafe(32)
    from reflex.crypto import keyring

    srv.ring = keyring.parse(f"v1;active=k2;k2={new};k1={env.key}")
    env.write_key("k2", new)
    env.run(env.write_alert(alert(2)))
    assert [r.headers["x-reflex-key-id"] for r in srv.received] == ["k1", "k2"]
    assert all(r.verdict is None for r in srv.received)


@pytest.mark.parametrize("status", [400, 401, 403, 413, 422])
def test_4xx_dead_letters_never_spools_no_drain(setup, status):
    env, srv = setup(actions=[("status", status)])
    env.prefill_spool([compact(alert(90))])
    a = alert(4)
    r = env.run(env.write_alert(a))
    assert r.returncode == 0
    assert env.dead_lines() == [compact(a)]
    assert env.spool_lines() == [compact(alert(90))]  # untouched, and no drain ran
    assert len(srv.received) == 1
    assert env.log_messages() == [f"alert 1797174609.4 dead-lettered: {status}"]


@pytest.mark.parametrize("status", [500, 502, 503])
def test_5xx_spools_without_drain(setup, status):
    env, srv = setup(actions=[("status", status)])
    env.prefill_spool([compact(alert(90))])
    a = alert(5)
    env.run(env.write_alert(a))
    assert env.spool_lines() == [compact(alert(90)), compact(a)]
    assert len(srv.received) == 1
    (msg,) = env.log_messages()
    assert re.fullmatch(rf"alert 1797174609\.5 spooled: http_{status} elapsed_ms=\d+", msg)


def test_connection_refused_spools_connect_error(make_env):
    env = make_env(free_port())
    a = alert(6)
    r = env.run(env.write_alert(a))
    assert r.returncode == 0 and r.wall <= SPOOL_BOUND_S
    assert env.spool_lines() == [compact(a)]
    (msg,) = env.log_messages()
    m = re.fullmatch(r"alert 1797174609\.6 spooled: connect_error elapsed_ms=(\d+)", msg)
    assert m and int(m.group(1)) <= 3500


def test_reset_mid_request_spools(setup):
    """QA K-13: the connection is reset mid-request; the alert is spooled, never lost."""
    env, srv = setup(actions=[("reset",)])
    a = alert(7)
    env.run(env.write_alert(a))
    assert env.spool_lines() == [compact(a)]
    (msg,) = env.log_messages()
    assert re.fullmatch(r"alert 1797174609\.7 spooled: connect_error elapsed_ms=\d+", msg)


@pytest.mark.parametrize("content", [
    None,  # missing file
    "kid=k1\n",
    "kid=k1\nkey=short\n",
    "kid=x1\nkey=" + "A" * 43 + "\n",
    "key=" + "A" * 43 + "\nkid=k1\n",
])
def test_key_unavailable_spools_and_sends_nothing(setup, content):
    env, srv = setup()
    if content is None:
        env.key_file.unlink()
    else:
        env.key_file.write_text(content)
    a = alert(8)
    env.run(env.write_alert(a))
    assert srv.received == []
    assert env.spool_lines() == [compact(a)]
    (msg,) = env.log_messages()
    assert re.fullmatch(r"alert 1797174609\.8 spooled: key_unavailable elapsed_ms=\d+", msg)


def test_invalid_json_dead_letters_without_sending(setup):
    env, srv = setup()
    raw = b'{"id": "1",\n "broken": '
    env.run(env.write_alert(raw))
    assert srv.received == []
    (line,) = env.dead_lines()
    assert json.loads(line) == raw.decode()  # kept, as one JSON string line
    assert env.log_messages() == ["alert unknown dead-lettered: invalid_json"]


@pytest.mark.parametrize("raw", [b"[1, 2]", b'{"a": NaN}', b"\xff\xfe{"])
def test_non_object_or_non_finite_is_invalid_json(setup, raw):
    env, srv = setup()
    env.run(env.write_alert(raw))
    assert srv.received == [] and len(env.dead_lines()) == 1
    assert env.log_messages() == ["alert unknown dead-lettered: invalid_json"]


def test_too_large_dead_letters_without_sending(setup):
    env, srv = setup()
    big = alert(9, full_log="x" * 262_200)
    env.run(env.write_alert(json.dumps(big).encode()))
    assert srv.received == []
    assert len(env.dead_lines()) == 1
    assert env.log_messages() == ["alert unknown dead-lettered: too_large"]


def test_alert_id_is_sanitised_in_log(setup):
    env, _ = setup()
    env.run(env.write_alert(alert("1\ncustom-n8n: forged line")))
    msgs = env.log_messages()  # every line still parses: no injected line
    assert msgs[0] == "alert 1?custom-n8n:?forged?line sent to reflex: 202"


def test_invalid_invocation_exits_zero(setup):
    env, srv = setup()
    for args in ([], ["--bogus"], ["--drain", "--bogus"]):
        r = env.run(*args)
        assert r.returncode == 0
    assert srv.received == []
    assert env.log_messages() == [
        "invalid invocation (expected <alert file>, --drain or --drain --dead-letter)"] * 3


def test_unreadable_alert_file_exits_zero(setup):
    env, srv = setup()
    r = env.run(env.root / "missing.json")
    assert r.returncode == 0 and srv.received == []
    assert env.log_messages() == ["alert unknown error: alert_file_unreadable"]


def test_queue_files_modes(setup):
    env, _ = setup(actions=[("status", 503)])
    env.run(env.write_alert(alert(1)))
    assert stat.S_IMODE(env.queue.stat().st_mode) == 0o750
    for name in ("spool.jsonl", "spool.lock"):
        assert stat.S_IMODE((env.queue / name).stat().st_mode) == 0o640


# --------------------------------------------------------------------- drain

def test_drain_after_success_delivers_spool_signed_afresh(setup):
    env, srv = setup()
    old = [compact(alert(n)) for n in (11, 12, 13)]
    env.prefill_spool(old)
    env.run(env.write_alert(alert(14)))
    assert [r.body for r in srv.received] == [compact(alert(14)), *old]
    assert all(r.verdict is None for r in srv.received)  # fresh timestamp passes the skew check
    assert env.spool_lines() == []
    msgs = env.log_messages()
    assert re.fullmatch(r"drain delivered=3 dead_lettered=0 remaining=0 stopped=none "
                        r"elapsed_ms=\d+", msgs[-1])


def test_drain_takes_at_most_20(setup):
    env, srv = setup()
    lines = [compact(alert(n)) for n in range(100, 125)]
    env.prefill_spool(lines)
    env.run(env.write_alert(alert(1)))
    assert len(srv.received) == 21
    assert env.spool_lines() == lines[20:]
    assert re.fullmatch(r"drain delivered=20 dead_lettered=0 remaining=5 stopped=none "
                        r"elapsed_ms=\d+", env.log_messages()[-1])


def test_drain_4xx_dead_letters_and_continues(setup):
    env, srv = setup(actions=[("status", 202), ("status", 202), ("status", 422), ("status", 200)])
    lines = [compact(alert(n)) for n in (21, 22, 23)]
    env.prefill_spool(lines)
    env.run(env.write_alert(alert(20)))
    assert env.spool_lines() == []
    assert env.dead_lines() == [lines[1]]
    msgs = env.log_messages()
    assert "alert 1797174609.22 dead-lettered: 422" in msgs
    assert re.fullmatch(r"drain delivered=2 dead_lettered=1 remaining=0 stopped=none "
                        r"elapsed_ms=\d+", msgs[-1])


@pytest.mark.parametrize(("action", "stopped"), [
    (("status", 503), "http_5xx"),
    (("reset",), "connect_error"),
    (("stall", 5), "timeout"),
])
def test_drain_stops_on_failure_keeping_order(setup, action, stopped):
    env, srv = setup(actions=[("status", 202), ("status", 202), action])
    lines = [compact(alert(n)) for n in (31, 32, 33, 34)]
    env.prefill_spool(lines)
    r = env.run(env.write_alert(alert(30)))
    assert r.wall <= DRAIN_BOUND_S
    assert env.spool_lines() == lines[1:]  # the failed line and all later ones stay, in order
    assert re.fullmatch(rf"drain delivered=1 dead_lettered=0 remaining=3 stopped={stopped} "
                        r"elapsed_ms=\d+", env.log_messages()[-1])


def test_drain_skipped_when_drain_lock_held(setup):
    """A-27: at most one drain; a second drainer logs stopped=locked and does not wait."""
    env, srv = setup()
    lines = [compact(alert(n)) for n in (41, 42)]
    env.prefill_spool(lines)
    with env.hold("drain.lock"):
        r = env.run(env.write_alert(alert(40)))
    assert r.wall < 2.0
    assert len(srv.received) == 1
    assert env.spool_lines() == lines
    assert re.fullmatch(r"drain delivered=0 dead_lettered=0 remaining=2 stopped=locked "
                        r"elapsed_ms=\d+", env.log_messages()[-1])


def test_append_waits_for_spool_lock(setup):
    env, srv = setup(actions=[("status", 503)])
    a = alert(50)
    with env.hold("spool.lock"):
        proc = env.start(env.write_alert(a))
        time.sleep(0.5)
        assert proc.poll() is None  # blocked on spool.lock, not appending
        assert env.spool_lines() == []
    assert proc.wait(timeout=10) == 0
    assert env.spool_lines() == [compact(a)]


def test_lines_appended_during_drain_survive(setup):
    """Step 4 removes delivered lines by exact bytes; a line appended meanwhile stays."""
    env, srv = setup(default=("slow", 202, 0.3))
    old = [compact(alert(n)) for n in (61, 62, 63)]
    env.prefill_spool(old)
    newcomer = compact(alert(64))
    proc = env.start(env.write_alert(alert(60)))
    deadline = time.monotonic() + 5
    while len(srv.received) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(srv.received) >= 2  # the drain is under way
    with env.hold("spool.lock"):
        with open(env.spool, "ab") as fh:
            fh.write(newcomer + b"\n")
    assert proc.wait(timeout=10) == 0
    assert env.spool_lines() == [newcomer]
    assert re.fullmatch(r"drain delivered=3 dead_lettered=0 remaining=1 stopped=none "
                        r"elapsed_ms=\d+", env.log_messages()[-1])


def test_remove_first_occurrences_handles_trimmed_head_and_duplicates(make_env):
    env = make_env(free_port())
    m = load_module(env.script)
    a, b, c, d = b"a", b"b", b"c", b"d"
    # Head already trimmed by the cap (a gone), d appended meanwhile, a duplicate b.
    assert m.remove_first_occurrences([b, c, b, d], [a, b, c]) == [b, d]
    assert m.remove_first_occurrences([], [a]) == []


def test_concurrent_spoolers_never_interleave(setup):
    env, srv = setup(default=("status", 503))
    alerts = [alert(n, full_log="y" * 20_000) for n in range(200, 212)]
    paths = [env.write_alert(a, f"c{i}.json") for i, a in enumerate(alerts)]
    procs = [env.start(p) for p in paths]
    assert all(p.wait(timeout=30) == 0 for p in procs)
    assert sorted(env.spool_lines()) == sorted(compact(a) for a in alerts)
    msgs = env.log_messages()  # every line is whole (LOG_LINE_RE)
    assert len(msgs) == 12 and all(" spooled: http_503 " in m for m in msgs)


def test_spool_cap_drops_oldest_and_counts(setup):
    env, srv = setup(actions=[("status", 503)] * 3, overrides={"SPOOL_CAP": 3000})
    big = [compact(alert(n, full_log="z" * 800)) for n in range(300, 303)]
    env.prefill_spool(big)  # about 3 x 1 KB: the next line does not fit
    a = alert(303, full_log="z" * 800)
    env.run(env.write_alert(a))
    lines = env.spool_lines()
    assert lines[-1] == compact(a) and lines[0] != big[0]
    assert env.spool.stat().st_size <= 3000
    dropped = 3 - (len(lines) - 1)
    assert (env.queue / "spool.dropped").read_text().strip() == str(dropped)
    msgs = env.log_messages()
    assert f"spool full, dropped {dropped} oldest (total dropped {dropped})" in msgs
    env.run(env.write_alert(alert(304, full_log="z" * 800), "x.json"))
    total = int((env.queue / "spool.dropped").read_text())
    assert total > dropped
    assert any(m.endswith(f"(total dropped {total})") for m in env.log_messages())


def test_dead_letter_cap(setup):
    env, srv = setup(default=("status", 422), overrides={"DEAD_LETTER_CAP": 2500})
    for n in range(5):
        env.run(env.write_alert(alert(400 + n, full_log="q" * 700), f"d{n}.json"))
    assert env.dead_letter.stat().st_size <= 2500
    assert env.dead_lines()[-1] == compact(alert(404, full_log="q" * 700))
    assert int((env.queue / "spool.dropped").read_text()) >= 2


def test_torn_last_line_is_not_merged(setup):
    env, srv = setup(actions=[("status", 503)])
    env.queue.mkdir()
    env.spool.write_bytes(b'{"id":"torn"')  # crash mid-append: no newline
    a = alert(500)
    env.run(env.write_alert(a))
    assert env.spool_lines() == [b'{"id":"torn"', compact(a)]


# --------------------------------------------------------------- manual modes

def test_manual_drain(setup):
    env, srv = setup()
    lines = [compact(alert(n)) for n in (71, 72)]
    env.prefill_spool(lines)
    r = env.run("--drain")
    assert r.returncode == 0
    assert [x.body for x in srv.received] == lines and env.spool_lines() == []
    assert re.fullmatch(r"drain delivered=2 dead_lettered=0 remaining=0 stopped=none "
                        r"elapsed_ms=\d+", env.log_messages()[-1])


def test_manual_drain_without_key(setup):
    env, srv = setup()
    env.prefill_spool([compact(alert(73))])
    env.key_file.unlink()
    env.run("--drain")
    assert srv.received == [] and len(env.spool_lines()) == 1
    assert re.fullmatch(r"drain delivered=0 dead_lettered=0 remaining=1 "
                        r"stopped=key_unavailable elapsed_ms=\d+", env.log_messages()[-1])


def test_dead_letter_pass(setup):
    env, srv = setup(actions=[("status", 202), ("status", 422), ("status", 200),
                              ("status", 503)])
    lines = [compact(alert(n)) for n in (81, 82, 83, 84, 85)]
    env.queue.mkdir()
    env.dead_letter.write_bytes(b"".join(x + b"\n" for x in lines))
    r = env.run("--drain", "--dead-letter")
    assert r.returncode == 0
    assert len(srv.received) == 4  # the 503 stops the pass; 85 is not tried
    assert all(x.verdict is None for x in srv.received)
    assert env.dead_lines() == [lines[1], lines[3], lines[4]]
    msgs = env.log_messages()
    assert "alert 1797174609.82 dead-lettered: 422" in msgs
    assert re.fullmatch(r"drain dead-letter delivered=2 dead_lettered=1 remaining=3 "
                        r"stopped=http_5xx elapsed_ms=\d+", msgs[-1])


# ---------------------------------------------------------- time budget 9.4

def test_budget_accept_and_stall(setup):
    """Reflex accepts and never answers: one delivery, spooled, within 3.5 s (spec 9.4)."""
    env, srv = setup(default=("stall", 10))
    r = env.run(env.write_alert(alert(600)))
    assert r.wall <= SPOOL_BOUND_S, r.wall
    (msg,) = env.log_messages()
    m = re.fullmatch(r"alert 1797174609\.600 spooled: timeout elapsed_ms=(\d+)", msg)
    assert m and int(m.group(1)) <= 3500


def test_budget_trickle_hits_total_timeout(setup):
    """Bytes keep arriving (no 2 s socket timeout fires): the 3.0 s ITIMER_REAL cap does."""
    env, srv = setup(default=("trickle", 0.5))
    r = env.run(env.write_alert(alert(601)))
    assert 2.9 <= r.wall <= SPOOL_BOUND_S, r.wall
    (msg,) = env.log_messages()
    assert re.fullmatch(r"alert 1797174609\.601 spooled: timeout elapsed_ms=\d+", msg)


def test_budget_drain_start_budget(setup):
    """Slow drain deliveries: no new delivery starts after 2.0 s; total within 6 s."""
    env, srv = setup(actions=[("status", 202)], default=("slow", 202, 0.45))
    lines = [compact(alert(n)) for n in range(700, 715)]
    env.prefill_spool(lines)
    r = env.run(env.write_alert(alert(699)))
    assert r.wall <= DRAIN_BOUND_S, r.wall
    msg = env.log_messages()[-1]
    m = re.fullmatch(r"drain delivered=(\d+) dead_lettered=0 remaining=(\d+) stopped=budget "
                     r"elapsed_ms=(\d+)", msg)
    assert m, msg
    delivered = int(m.group(1))
    assert 3 <= delivered <= 6 and int(m.group(2)) == 15 - delivered
    assert int(m.group(3)) <= 6000
    assert env.spool_lines() == lines[delivered:]


def test_budget_drain_hard_budget(setup):
    """A drain delivery that stalls is cut at 2.5 s from the drain start; total within 6 s."""
    env, srv = setup(actions=[("status", 202), ("slow", 202, 1.5)],
                     default=("trickle", 0.2))
    lines = [compact(alert(n)) for n in range(800, 803)]
    env.prefill_spool(lines)
    r = env.run(env.write_alert(alert(799)))
    assert r.wall <= DRAIN_BOUND_S, r.wall
    drain_reqs = srv.received[1:]
    assert len(drain_reqs) == 2
    m = re.fullmatch(r"drain delivered=1 dead_lettered=0 remaining=2 stopped=timeout "
                     r"elapsed_ms=(\d+)", env.log_messages()[-1])
    assert m
    # The second drain delivery started about 1.5 s into the drain and was cut by
    # min(3.0, 2.5 - elapsed), so it ended about 1 s later, not 3 s later.
    assert r.wall - (drain_reqs[1].at - drain_reqs[0].at) < 4.0
    assert env.spool_lines() == lines[1:]


def test_budget_unreachable_then_recovery_sequence(make_env, mock):
    """The AT-055 V sequence locally: 3 alerts spool while Reflex is down, a 4th drains them."""
    port = free_port()
    env = make_env(port)
    for n in (1, 2, 3):
        r = env.run(env.write_alert(alert(900 + n), f"s{n}.json"))
        assert r.wall <= SPOOL_BOUND_S
    assert len(env.spool_lines()) == 3
    srv = None
    for _ in range(20):  # bind the mock to the port that was refusing
        try:
            srv = MockReflex(key=env.key)
            break
        except OSError:
            time.sleep(0.05)
    assert srv is not None
    try:
        env2_script = build_script(env.root, {"URL_HOST": "127.0.0.1", "URL_PORT": srv.port,
                                              "KEY_FILE": str(env.key_file),
                                              "QUEUE_DIR": str(env.queue),
                                              "LOG_FILE": str(env.log_file)})
        env.script = env2_script
        r = env.run(env.write_alert(alert(904), "s4.json"))
        assert r.wall <= DRAIN_BOUND_S
        assert len(srv.received) == 4 and all(x.verdict is None for x in srv.received)
        msgs = env.log_messages()
        assert msgs[-2] == "alert 1797174609.904 sent to reflex: 202"
        m = re.fullmatch(r"drain delivered=3 dead_lettered=0 remaining=0 stopped=none "
                         r"elapsed_ms=(\d+)", msgs[-1])
        assert m and int(m.group(1)) <= 6000
        assert env.spool_lines() == []
    finally:
        srv.close()


def test_exit_zero_even_on_internal_error(setup):
    env, srv = setup(actions=[("status", 503)])
    env.queue.parent.joinpath("queue").write_text("not a directory")  # queue path is a file
    r = env.run(env.write_alert(alert(950)))
    assert r.returncode == 0 and r.stderr == ""
    (msg,) = env.log_messages()
    assert msg.startswith("alert 1797174609.950 error: spool_write_failed ")

