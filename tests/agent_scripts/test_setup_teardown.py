"""``setup.sh``, ``teardown.sh`` and ``pins.py`` against a fake ``ssh`` (spec 7.5, 7.7, 8.1, 8.2)
[REQ-TEST-001, REQ-TEST-005, REQ-CISO-035].

The scripts run unchanged from a throw-away git repository holding copies of the files they read;
``ssh`` on ``PATH`` is a recorder that answers each remote command from a scenario table, so no host
is reached. The live run of both scripts is AT-059 (``scripts/live/at059-teardown-setup.sh``, WP-26).
"""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [pytest.mark.at("AT-057"), pytest.mark.wp19]

ROOT = Path(__file__).resolve().parents[2]
COPIED = [
    "scripts/test-agent/setup.sh", "scripts/test-agent/teardown.sh", "scripts/test-agent/pins.py",
    "deploy/test-agent/compose.yaml", "deploy/test-agent/python3.pin",
    "wazuh/rbac/policy.json", "n8n/workflows/config.json",
]
# The site copy of reflex.env, which pins.py finds through REFLEX_PINS_ENV (relative to the repo).
SITE_REFLEX_ENV = "deploy/reflex-host/reflex.env"
PROTECTED = "000,005,008,010,011,012"
PINS_ENV = {"REFLEX_PINS_ENV": SITE_REFLEX_ENV}
SITE = {"REFLEX_SSH_PORT": "2222", "REFLEX_WAZUH_SSH": "wazuh-host", "REFLEX_AGENT_SSH": "agent-host"}
KEY_LINE = "014 reflex-test-01 any testkeymaterialnotasecret"
IMAGE_ID = "sha256:" + "ab" * 32
UNPINNED = {"wazuh/rbac/policy.json": "UNPINNED", "n8n/workflows/config.json": "UNPINNED",
            "deploy/reflex-host/reflex.env": ""}

FAKE_SSH = r'''#!PYTHON
import json, os, re, sys
args = sys.argv[1:]
i = 0
while i < len(args) and args[i].startswith("-"):
    i += 2 if args[i] in ("-p", "-o") else 1
host, command = args[i], " ".join(args[i + 1:])
data = sys.stdin.read() if not sys.stdin.isatty() else ""
with open(os.environ["FAKE_SSH_LOG"], "a") as log:
    log.write(json.dumps({"host": host, "cmd": command, "stdin": data}) + "\n")
for rule in json.load(open(os.environ["FAKE_SSH_SCENARIO"])):
    if rule["host"] == host and re.search(rule["match"], command):
        sys.stdout.write(rule.get("out", ""))
        sys.exit(rule.get("rc", 0))
sys.exit(0)
'''


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture
def env(tmp_path):
    repo = tmp_path / "repo"
    for rel in COPIED:
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, repo / rel)
    example = (ROOT / "deploy/reflex-host/reflex.env.example").read_text()
    example = re.sub(r"(?m)^REFLEX_PROTECTED_AGENT_IDS=.*$", f"REFLEX_PROTECTED_AGENT_IDS={PROTECTED}", example)
    (repo / SITE_REFLEX_ENV).parent.mkdir(parents=True, exist_ok=True)
    (repo / SITE_REFLEX_ENV).write_text(example)
    # The fixture starts unpinned whatever this checkout pins (WP-24 commits a real pin).
    subprocess.run([sys.executable, "-I", str(repo / "scripts/test-agent/pins.py"), "unpin"], check=True,
                   capture_output=True, env={**os.environ, **PINS_ENV, "REFLEX_REPO_ROOT": str(repo)})
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "fixture")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    ssh = bindir / "ssh"
    ssh.write_text(FAKE_SSH.replace("PYTHON", sys.executable))
    ssh.chmod(ssh.stat().st_mode | stat.S_IXUSR)
    return {"repo": repo, "bin": bindir, "log": tmp_path / "ssh.jsonl", "scenario": tmp_path / "scenario.json"}


def run(env, script: str, rules: list[dict], extra: dict | None = None, args: tuple = ()):
    env["scenario"].write_text(json.dumps(rules))
    if env["log"].exists():
        env["log"].unlink()
    proc_env = {**os.environ, "PATH": f"{env['bin']}:{os.environ['PATH']}",
                "FAKE_SSH_LOG": str(env["log"]), "FAKE_SSH_SCENARIO": str(env["scenario"]),
                "REFLEX_REPO_ROOT": str(env["repo"]), "REFLEX_AGENT_WAIT_S": "0", **PINS_ENV, **SITE,
                **(extra or {})}
    proc = subprocess.run(["bash", str(env["repo"] / "scripts" / "test-agent" / script), *args],
                          capture_output=True, text=True, env=proc_env, timeout=60)
    calls = [json.loads(line) for line in env["log"].read_text().splitlines()] if env["log"].exists() else []
    return proc, calls


def pins(env) -> dict:
    out = subprocess.run([sys.executable, str(env["repo"] / "scripts/test-agent/pins.py"), "show"],
                         capture_output=True, text=True, env={**os.environ, **PINS_ENV, "REFLEX_REPO_ROOT": str(env["repo"])},
                         check=True)
    return json.loads(out.stdout)


def key_json(line: str = KEY_LINE) -> str:
    return json.dumps({"error": 0, "data": base64.b64encode(line.encode()).decode()})


def setup_rules(agent_id: str = "014", groups: str = "Groups (1):\n  default (3)\n",
                active: bool = True) -> list[dict]:
    return [
        {"host": "wazuh-host", "match": r"manage_agents -l$",
         "out": "Available agents: \n   ID: 002, Name: other, IP: any\n"},
        {"host": "agent-host", "match": r"^docker build ", "out": IMAGE_ID + "\n"},
        {"host": "agent-host", "match": r"^docker image inspect", "out": IMAGE_ID + "\n"},
        {"host": "wazuh-host", "match": r"manage_agents -a any -n reflex-test-01$",
         "out": f"Confirm adding it?(y/n): Agent added with ID {agent_id}.\n\nmanage_agents: Exiting.\n"},
        {"host": "wazuh-host", "match": r"agent_groups -l$", "out": groups},
        {"host": "wazuh-host", "match": rf"manage_agents -j -e {agent_id}$", "out": key_json()},
        {"host": "wazuh-host", "match": r"agent_control -l$",
         "out": f"   ID: {agent_id}, Name: reflex-test-01, IP: any, {'Active' if active else 'Disconnected'}\n"},
        {"host": "wazuh-host", "match": r"manage_agents -r ", "out": f"Agent '{agent_id}' removed.\n"},
    ]


def cmds(calls, host: str | None = None) -> list[str]:
    return [c["cmd"] for c in calls if host is None or c["host"] == host]


# ---------------------------------------------------------------- setup.sh


def test_setup_builds_enrols_imports_key_starts_and_pins(env):
    proc, calls = run(env, "setup.sh", setup_rules())
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "014"
    pin = (ROOT / "deploy/test-agent/python3.pin").read_text().strip()
    sha12 = subprocess.run(["git", "-C", str(env["repo"]), "rev-parse", "HEAD"], capture_output=True,
                           text=True, check=True).stdout[:12]
    build = next(c for c in calls if c["cmd"].startswith("docker build"))
    assert build["host"] == "agent-host"
    assert f"--build-arg PYTHON3_PIN={pin}" in build["cmd"]
    assert f"-t reflex-test-agent:4.14.11-{sha12} -" in build["cmd"]
    assert build["stdin"], "the build context (git archive) travels on stdin"
    image_id = next(c for c in calls if "image-id" in c["cmd"])
    assert image_id["stdin"] == f"{IMAGE_ID} reflex-test-agent:4.14.11-{sha12}\n"
    dotenv = next(c for c in calls if "/opt/reflex-test-agent/.env" in c["cmd"])
    assert dotenv["stdin"] == f"REFLEX_TEST_AGENT_IMAGE=reflex-test-agent:4.14.11-{sha12}\n"
    compose = next(c for c in calls if "compose.yaml.new" in c["cmd"])
    assert compose["stdin"] == (ROOT / "deploy/test-agent/compose.yaml").read_text()
    keys = next(c for c in calls if "client.keys.new" in c["cmd"])
    assert keys["host"] == "agent-host" and keys["stdin"] == KEY_LINE + "\n"
    assert "chown 0:999" in keys["cmd"] and "chmod 0640" in keys["cmd"]
    assert "testkeymaterial" not in proc.stdout + proc.stderr
    on_wazuh = cmds(calls, "wazuh-host")
    assert any(c.endswith("agent_groups -a -g reflex-test -q") for c in on_wazuh)
    assert any(c.endswith("agent_groups -a -i 014 -g reflex-test -q -f") for c in on_wazuh)
    assert any("docker compose up -d" in c for c in cmds(calls, "agent-host"))
    assert all(c["host"] in ("wazuh-host", "agent-host") for c in calls)
    assert pins(env) == {"wazuh/rbac/policy.json": "014", "n8n/workflows/config.json": "014",
                         "deploy/reflex-host/reflex.env": "014"}
    assert "P-03.3" in proc.stderr


def test_setup_skips_group_creation_when_the_group_exists(env):
    proc, calls = run(env, "setup.sh", setup_rules(groups="Groups (2):\n  default (3)\n  reflex-test (0)\n"))
    assert proc.returncode == 0, proc.stderr
    assert not any(c.endswith("agent_groups -a -g reflex-test -q") for c in cmds(calls, "wazuh-host"))


@pytest.mark.parametrize("agent_id", ["000", "005", "008", "010", "011", "012"])
def test_setup_removes_and_refuses_a_production_id(env, agent_id):
    proc, calls = run(env, "setup.sh", setup_rules(agent_id=agent_id))
    assert proc.returncode == 3
    assert any(c.endswith(f"manage_agents -r {agent_id}") for c in cmds(calls, "wazuh-host"))
    assert not any("client.keys" in c or "compose up" in c or "agent_groups" in c for c in cmds(calls))
    assert pins(env) == UNPINNED


def test_setup_refuses_while_a_pin_is_set(env):
    subprocess.run([sys.executable, str(env["repo"] / "scripts/test-agent/pins.py"), "pin", "014"],
                   env={**os.environ, **PINS_ENV, "REFLEX_REPO_ROOT": str(env["repo"])}, check=True, capture_output=True)
    _git(env["repo"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "pin")
    proc, calls = run(env, "setup.sh", setup_rules())
    assert proc.returncode == 1
    assert calls == []
    assert "still pins" in proc.stderr


def test_setup_refuses_a_dirty_tree(env):
    (env["repo"] / "deploy/test-agent/compose.yaml").write_text("changed\n")
    proc, calls = run(env, "setup.sh", setup_rules())
    assert proc.returncode == 1 and calls == []
    assert "not clean" in proc.stderr


def test_setup_refuses_when_the_agent_name_exists(env):
    rules = setup_rules()
    rules[0] = {"host": "wazuh-host", "match": r"manage_agents -l$",
                "out": "   ID: 013, Name: reflex-test-01, IP: any\n"}
    proc, calls = run(env, "setup.sh", rules)
    assert proc.returncode == 1
    assert cmds(calls) == [c["cmd"] for c in calls if c["cmd"].endswith("manage_agents -l")]
    assert "teardown.sh" in proc.stderr


def test_setup_fails_without_pinning_when_the_agent_never_turns_active(env):
    proc, calls = run(env, "setup.sh", setup_rules(active=False))
    assert proc.returncode == 1
    assert "not Active" in proc.stderr
    assert pins(env) == UNPINNED


def test_setup_refuses_a_bad_key_extract(env):
    rules = setup_rules()
    rules[5] = {"host": "wazuh-host", "match": r"manage_agents -j -e 014$", "out": json.dumps({"error": 1, "message": "x"})}
    proc, calls = run(env, "setup.sh", rules)
    assert proc.returncode == 1
    assert not any("compose up" in c for c in cmds(calls))
    assert pins(env) == UNPINNED


def test_setup_takes_no_arguments(env):
    proc, calls = run(env, "setup.sh", setup_rules(), args=("--now",))
    assert proc.returncode == 64 and calls == []


# ---------------------------------------------------------------- teardown.sh


def teardown_rules(agent_id: str | None = "014", env_rc: int = 1, removed: bool = True) -> list[dict]:
    listing = f"   ID: {agent_id}, Name: reflex-test-01, IP: any\n" if agent_id else ""
    return [
        {"host": "wazuh-host", "match": r"manage_agents -l$", "out": "Available agents: \n   ID: 002, Name: x, IP: any\n" + listing},
        {"host": "agent-host", "match": r"grep -qx", "rc": env_rc},
        {"host": "wazuh-host", "match": r"manage_agents -r ",
         "out": f"Agent '{agent_id}' removed.\n" if removed else "Invalid ID\n"},
    ]


def test_teardown_stops_shreds_and_removes(env):
    proc, calls = run(env, "teardown.sh", teardown_rules())
    assert proc.returncode == 0, proc.stderr
    on_agent = cmds(calls, "agent-host")
    assert "grep -qx 'REFLEX_TEST_AGENT_ID=014' /opt/reflex/reflex.env" in on_agent[0]
    assert any("docker compose down" in c for c in on_agent)
    assert any("shred -u /opt/reflex-test-agent/client.keys" in c for c in on_agent)
    assert cmds(calls, "wazuh-host")[-1].endswith("manage_agents -r 014")


def test_teardown_refuses_while_the_repository_pins_the_id(env):
    subprocess.run([sys.executable, str(env["repo"] / "scripts/test-agent/pins.py"), "pin", "014"],
                   env={**os.environ, **PINS_ENV, "REFLEX_REPO_ROOT": str(env["repo"])}, check=True, capture_output=True)
    proc, calls = run(env, "teardown.sh", teardown_rules())
    assert proc.returncode == 1
    assert "still pinned in the repository" in proc.stderr
    for path in ("wazuh/rbac/policy.json", "n8n/workflows/config.json", "deploy/reflex-host/reflex.env"):
        assert path in proc.stderr
    assert not any("compose down" in c or "shred" in c or "manage_agents -r" in c for c in cmds(calls))


@pytest.mark.parametrize("path", ["wazuh/rbac/policy.json", "n8n/workflows/config.json", "deploy/reflex-host/reflex.env"])
def test_teardown_refuses_when_any_single_pin_names_the_id(env, path):
    target = env["repo"] / path
    text = target.read_text()
    if path.endswith("reflex.env"):
        target.write_text(text.replace("REFLEX_TEST_AGENT_ID=\n", "REFLEX_TEST_AGENT_ID=014\n"))
    else:
        target.write_text(text.replace("UNPINNED", "014"))
    proc, calls = run(env, "teardown.sh", teardown_rules())
    assert proc.returncode == 1 and path in proc.stderr
    assert not any("compose down" in c for c in cmds(calls))


def test_teardown_refuses_while_h2_reflex_env_pins_the_id(env):
    proc, calls = run(env, "teardown.sh", teardown_rules(env_rc=0))
    assert proc.returncode == 1 and "/opt/reflex/reflex.env" in proc.stderr
    assert not any("compose down" in c or "manage_agents -r" in c for c in cmds(calls))


def test_teardown_fails_closed_when_h2_reflex_env_cannot_be_read(env):
    proc, calls = run(env, "teardown.sh", teardown_rules(env_rc=255))
    assert proc.returncode == 1 and "fail closed" in proc.stderr
    assert not any("compose down" in c for c in cmds(calls))


@pytest.mark.parametrize("agent_id", ["000", "005", "008", "010", "011", "012"])
def test_teardown_refuses_a_production_id(env, agent_id):
    proc, calls = run(env, "teardown.sh", teardown_rules(agent_id=agent_id))
    assert proc.returncode == 3
    assert cmds(calls) == ["docker exec single-node-wazuh.manager-1 /var/ossec/bin/manage_agents -l"]


def test_teardown_without_an_enrolled_agent_only_stops_the_container(env):
    proc, calls = run(env, "teardown.sh", teardown_rules(agent_id=None))
    assert proc.returncode == 0, proc.stderr
    assert any("compose down" in c for c in cmds(calls, "agent-host"))
    assert not any("manage_agents -r" in c for c in cmds(calls))


def test_teardown_fails_when_hi_does_not_confirm_removal(env):
    proc, _ = run(env, "teardown.sh", teardown_rules(removed=False))
    assert proc.returncode == 1 and "did not confirm" in proc.stderr


def test_teardown_refuses_two_agents_with_the_name(env):
    rules = teardown_rules()
    rules[0]["out"] += "   ID: 015, Name: reflex-test-01, IP: any\n"
    proc, calls = run(env, "teardown.sh", rules)
    assert proc.returncode == 1 and "resolve by hand" in proc.stderr
    assert len(calls) == 1


def test_manager_container_is_configurable(env):
    proc, calls = run(env, "teardown.sh", teardown_rules(),
                      extra={"REFLEX_MANAGER_CONTAINER": "wazuh-manager-x"})
    assert proc.returncode == 0
    assert all("wazuh-manager-x" in c for c in cmds(calls, "wazuh-host"))


# ---------------------------------------------------------------- pins.py


def _pins(env, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(env["repo"] / "scripts/test-agent/pins.py"), *args],
                          capture_output=True, text=True, env={**os.environ, **PINS_ENV, "REFLEX_REPO_ROOT": str(env["repo"])})


def test_pins_round_trip_keeps_every_other_byte(env):
    before = {p: (env["repo"] / p).read_bytes() for p in UNPINNED}
    assert _pins(env, "check-clear").returncode == 0
    assert _pins(env, "pin", "014").returncode == 0
    assert _pins(env, "check-clear").returncode == 1
    assert _pins(env, "check-unpinned", "014").returncode == 1
    assert _pins(env, "check-unpinned", "015").returncode == 0
    assert _pins(env, "unpin").returncode == 0
    assert {p: (env["repo"] / p).read_bytes() for p in UNPINNED} == before


@pytest.mark.parametrize("bad", ["000", "005", "008", "010", "011", "012", "13", "123456", "01a", ""])
def test_pins_refuse_production_or_malformed_ids(env, bad):
    assert _pins(env, "pin", bad).returncode == 3
    assert pins(env) == UNPINNED


def test_pins_usage_and_malformed_files(env):
    assert _pins(env).returncode == 64
    assert _pins(env, "pin").returncode == 64
    (env["repo"] / "deploy/reflex-host/reflex.env").write_text("NOTHING=1\n")
    result = _pins(env, "show")
    assert result.returncode == 1 and "REFLEX_TEST_AGENT_ID" in result.stderr

