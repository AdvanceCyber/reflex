"""``logtest-assert.py`` and the rule 101470 / 101471 case files (spec 8.6, 12.7, QA G-15)
[REQ-WAZ-007, REQ-TEST-003, REQ-CISO-022].

Two layers:
  * unit: the script against a fake ``docker`` that replays real ``wazuh-logtest`` 4.14.11 output
    (captured from a throwaway manager at WP-19), covering parsing, judging and every exit code;
  * live: a digest-pinned ``wazuh/wazuh-manager:4.14.11`` container with the repository decoders and
    rules installed runs both case files (exit 0), then a rules file with the ``<location>`` lines
    removed, where the negative cases must fire and the script must exit 1.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

pytestmark = [pytest.mark.wp19]

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "wazuh-host" / "logtest-assert.py"
CASES_470 = ROOT / "wazuh" / "logtest" / "cases-101470.json"
CASES_471 = ROOT / "wazuh" / "logtest" / "cases-101471.json"
MANAGER_IMAGE = ("wazuh/wazuh-manager:4.14.11@sha256:"
                 "5294323d7623bc9e20a80f89332a9c8553e21e99fb31a69a91377fa2dec013d2")

# Real wazuh-logtest 4.14.11 output (local manager, WP-19), the event text shortened.
HEAD = """
Starting wazuh-logtest v4.14.11
Type one log per line

**Phase 1: Completed pre-decoding.
\tfull event: 'reflex-selftest: marker srcip=203.0.113.10 nonce=0c7d9e1f-2a3b-4c5d-8e6f-7a8b9c0d1e2f'

**Phase 2: Completed decoding.
\tname: 'reflex-selftest'
\textra_data: '0c7d9e1f-2a3b-4c5d-8e6f-7a8b9c0d1e2f'
\tsrcip: '203.0.113.10'
"""
PHASE3 = """
**Phase 3: Completed filtering (rules).
\tid: '{rule}'
\tlevel: '{level}'
\tdescription: 'Reflex self-test marker from reflex-test-01 (srcip 203.0.113.10)'
\tgroups: '['reflex', 'reflex_selftest']'
\tfiredtimes: '1'
\tmail: 'False'
**Alert to be generated.
"""

FAKE_DOCKER = r'''#!PYTHON
import json, os, sys
args = sys.argv[1:]
log = sys.stdin.read()
with open(os.environ["FAKE_DOCKER_LOG"], "a") as fh:
    fh.write(json.dumps({"args": args, "stdin": log}) + "\n")
answers = json.load(open(os.environ["FAKE_DOCKER_ANSWERS"]))
location = args[args.index("-l") + 1]
answer = answers.get(location, answers.get("*"))
sys.stdout.write(answer["out"])
sys.exit(answer.get("rc", 0))
'''


def load_module():
    loader = importlib.machinery.SourceFileLoader("logtest_assert_under_test", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture
def fake(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    docker = bindir / "docker"
    docker.write_text(FAKE_DOCKER.replace("PYTHON", sys.executable))
    docker.chmod(docker.stat().st_mode | stat.S_IXUSR)
    state = {"bin": bindir, "log": tmp_path / "docker.jsonl", "answers": tmp_path / "answers.json"}

    def run(cases: Path | list, answers: dict, *extra: str) -> tuple[subprocess.CompletedProcess, list]:
        if isinstance(cases, list):
            path = tmp_path / "cases.json"
            path.write_text(json.dumps(cases))
            cases = path
        state["answers"].write_text(json.dumps(answers))
        if state["log"].exists():
            state["log"].unlink()
        env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}",
               "FAKE_DOCKER_LOG": str(state["log"]), "FAKE_DOCKER_ANSWERS": str(state["answers"])}
        done = subprocess.run([sys.executable, "-I", str(SCRIPT), str(cases), *extra],
                              capture_output=True, text=True, env=env, timeout=60)
        calls = [json.loads(line) for line in state["log"].read_text().splitlines()] if state["log"].exists() else []
        return done, calls

    return run


def fired(rule: str, level: int) -> dict:
    return {"out": HEAD + PHASE3.format(rule=rule, level=level)}


NONE = {"out": HEAD}
SELFTEST = "(reflex-test-01) any->/var/log/reflex-selftest.log"


# ------------------------------------------------------------------ unit


def test_case_files_have_positive_and_negative_cases():
    mod = load_module()
    for path, rule, level in ((CASES_470, "101470", 10), (CASES_471, "101471", 3)):
        cases = mod.load_cases(str(path))
        positives = [c for c in cases if c["expect_rule"] is not None]
        negatives = [c for c in cases if c["expect_rule"] is None]
        assert positives and negatives
        assert {(c["expect_rule"], c["expect_level"]) for c in positives} == {(rule, level)}
        assert len({c["location"] for c in cases}) >= 2, "a negative case differs by location"


def test_parse_phase3_reads_the_real_block():
    mod = load_module()
    assert mod.parse_phase3(HEAD + PHASE3.format(rule="101470", level=10)) == ("101470", 10)
    assert mod.parse_phase3(HEAD) == (None, None)
    assert mod.parse_phase3("") == (None, None)


def test_all_cases_pass_with_one_session_per_case(fake):
    answers = {SELFTEST: fired("101470", 10), "*": NONE}
    done, calls = fake(CASES_470, answers, "--container", "mgr-x")
    assert done.returncode == 0, done.stdout
    assert "RESULT PASS 4 of 4" in done.stdout
    cases = json.loads(CASES_470.read_text())
    assert len(calls) == len(cases)
    for call, case in zip(calls, cases, strict=True):
        assert call["args"] == ["exec", "-i", "mgr-x", "/var/ossec/bin/wazuh-logtest", "-l", case["location"]]
        assert call["stdin"] == case["log"] + "\n", "the log travels on stdin, never in argv"


def test_default_container_is_the_hi_manager(fake):
    done, calls = fake(CASES_470, {SELFTEST: fired("101470", 10), "*": NONE})
    assert done.returncode == 0
    assert all(c["args"][2] == "single-node-wazuh.manager-1" for c in calls)


def test_a_negative_case_that_fires_fails(fake):
    done, _ = fake(CASES_470, {"*": fired("101470", 10)})
    assert done.returncode == 1
    assert "RESULT FAIL 2 of 4" in done.stdout


def test_wrong_level_or_rule_fails(fake):
    assert fake(CASES_470, {SELFTEST: fired("101470", 9), "*": NONE})[0].returncode == 1
    assert fake(CASES_470, {SELFTEST: fired("5710", 10), "*": NONE})[0].returncode == 1
    assert fake(CASES_470, {"*": NONE})[0].returncode == 1


def test_a_negative_case_may_match_some_other_rule(fake):
    done, _ = fake(CASES_470, {SELFTEST: fired("101470", 10), "*": fired("1002", 2)})
    assert done.returncode == 0, done.stdout


def test_a_logtest_error_fails_the_case(fake):
    done, _ = fake(CASES_470, {SELFTEST: {"out": HEAD + PHASE3.format(rule="101470", level=10), "rc": 1},
                               "*": NONE})
    assert done.returncode == 1 and "wazuh-logtest exited 1" in done.stdout


def test_transcript_file_matches_stdout(fake, tmp_path):
    out = tmp_path / "transcript.txt"
    done, _ = fake(CASES_470, {SELFTEST: fired("101470", 10), "*": NONE}, "--transcript", str(out))
    assert done.returncode == 0
    assert out.read_text() == done.stdout


GOOD = {"name": "p", "location": SELFTEST, "log": "x", "expect_rule": "101470", "expect_level": 10}


@pytest.mark.parametrize("cases", [
    [],
    {"not": "a list"},
    [{**GOOD, "extra": 1}],
    [{k: v for k, v in GOOD.items() if k != "name"}],
    [{**GOOD, "log": "two\nlines"}],
    [{**GOOD, "log": ""}],
    [{**GOOD, "location": "bad\tlocation"}],
    [{**GOOD, "expect_rule": None}],                   # negative with a level
    [{**GOOD, "expect_rule": None, "expect_level": None}],  # no positive case
    [{**GOOD, "expect_level": True}],
    [{**GOOD, "expect_level": 17}],
    [{**GOOD, "expect_rule": "abc"}],
])
def test_bad_case_files_exit_64_without_running_logtest(fake, cases):
    done, calls = fake(cases, {"*": NONE})
    assert done.returncode == 64 and calls == []


def test_unreadable_case_file_and_bad_arguments_exit_64(fake, tmp_path):
    assert fake(tmp_path / "missing.json", {"*": NONE})[0].returncode == 64
    done = subprocess.run([sys.executable, "-I", str(SCRIPT)], capture_output=True, text=True)
    assert done.returncode == 64


# ------------------------------------------------------------------ live (digest-pinned manager)


def _docker_ok() -> bool:
    return shutil.which("docker") is not None and subprocess.run(
        ["docker", "info"], capture_output=True, timeout=60).returncode == 0


def _sh(name: str, script: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "exec", name, "sh", "-c", script], capture_output=True, text=True,
                          timeout=timeout)


def _install(name: str, rules: Path) -> None:
    for src, dst in ((ROOT / "wazuh" / "decoders" / "reflex_decoders.xml", "/var/ossec/etc/decoders/"),
                     (rules, "/var/ossec/etc/rules/reflex_rules.xml")):
        subprocess.run(["docker", "cp", str(src), f"{name}:{dst}"], check=True, capture_output=True, timeout=60)
    _sh(name, "chown wazuh:wazuh /var/ossec/etc/decoders/reflex_decoders.xml /var/ossec/etc/rules/reflex_rules.xml"
              " && chmod 0660 /var/ossec/etc/decoders/reflex_decoders.xml /var/ossec/etc/rules/reflex_rules.xml")
    test = _sh(name, "/var/ossec/bin/wazuh-analysisd -t")
    assert test.returncode == 0, test.stdout + test.stderr
    restart = _sh(name, "/var/ossec/bin/wazuh-control restart", timeout=300)
    assert restart.returncode == 0, restart.stdout + restart.stderr
    deadline = time.monotonic() + 300
    probe = None
    while time.monotonic() < deadline:
        probe = subprocess.run(["docker", "exec", "-i", name, "/var/ossec/bin/wazuh-logtest"],
                               input="probe\n", capture_output=True, text=True, timeout=60)
        if "Phase 1" in probe.stdout + probe.stderr:          # logtest writes to either stream
            return
        time.sleep(3)
    log = _sh(name, "tail -n 30 /var/ossec/logs/ossec.log").stdout
    pytest.fail(f"wazuh-logtest did not answer after the restart: {probe.stdout[-500:]!r}"
                f" {probe.stderr[-500:]!r}\n{log}")


@pytest.fixture(scope="module")
def manager():
    if not _docker_ok():
        if os.environ.get("CI") == "true":
            pytest.fail("docker is required for the WP-19 logtest tests in CI")
        pytest.skip("docker not available")
    name = f"reflex-logtest-{uuid.uuid4().hex[:8]}"
    subprocess.run(["docker", "run", "-d", "--name", name, "--network", "bridge", MANAGER_IMAGE],
                   check=True, capture_output=True, timeout=900)
    try:
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            if _sh(name, "ls /var/ossec/var/run/wazuh-analysisd-*.pid >/dev/null 2>&1"
                         " && ls /var/ossec/var/run/wazuh-apid-*.pid >/dev/null 2>&1").returncode == 0:
                break
            time.sleep(3)
        else:
            pytest.fail("local manager did not start")
        time.sleep(10)                                     # let the init scripts finish
        yield name
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=120)


def _assert(name: str, cases: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", str(SCRIPT), str(cases), "--container", name],
                          capture_output=True, text=True, timeout=600)


def test_live_case_files_pass_then_fail_without_location(manager, tmp_path):
    _install(manager, ROOT / "wazuh" / "rules" / "reflex_rules.xml")
    for cases in (CASES_470, CASES_471):
        done = _assert(manager, cases)
        assert done.returncode == 0, done.stdout[-3000:]
        assert re.search(r"RESULT PASS (\d+) of \1 ", done.stdout)

    rules = (ROOT / "wazuh" / "rules" / "reflex_rules.xml").read_text(encoding="utf-8")
    loose = re.sub(r"^\s*<location[^>]*>.*?</location>\s*\n", "", rules, flags=re.M)
    assert "<location" not in loose and loose != rules
    mutated = tmp_path / "reflex_rules.xml"
    mutated.write_text(loose, encoding="utf-8")
    _install(manager, mutated)
    for cases in (CASES_470, CASES_471):
        done = _assert(manager, cases)
        assert done.returncode == 1, done.stdout[-3000:]
        assert "### FAIL: expected no rule in" in done.stdout
