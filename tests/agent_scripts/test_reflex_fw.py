"""AT-057 (L): ``reflex-fw`` and its sweeper inside a throwaway test-agent container (spec 8.3, 8.4,
13.2) [REQ-AR-001, REQ-AR-002, REQ-AR-003, REQ-AR-004, REQ-RB-006, REQ-TEST-002].

Every case runs the production script from ``deploy/test-agent/Dockerfile`` (``reflex-test-agent:ci``)
with ``NET_ADMIN`` in the container's own network namespace, fed exactly as execd feeds it (no
arguments, one JSON line on stdin, P-04.2). The 8.3 validation table, the add / unblock idempotence,
both address families, the estate allowlist, the 30 s sweep grace and ``exp=0`` immunity, and the
AT-057 sequence (swept while Reflex is away, later unblock ``already_absent``) are asserted on the
real ``iptables-nft`` listing and the real ``active-responses.log``.
"""

from __future__ import annotations

import json
import re
import time
import uuid

import agent_support
import pytest

agent_image = agent_support.agent_image
agent = agent_support.agent

pytestmark = [pytest.mark.at("AT-057"), pytest.mark.wp19]

LINE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z reflex-fw: (\S+) run=(\S+) ip=(\S+)"
                     r" exp=(\S+) result=(.*)$")
GLOBAL4, GLOBAL6 = "9.9.9.9", "2620:fe::9"


# The shipped allow list is empty site configuration; these global stand-ins play the estate.
ESTATE = ("8.8.4.4", "1.0.0.1")
ALLOW_FILE = "/var/ossec/etc/reflex-fw-allow.txt"


@pytest.fixture
def box(agent):
    agent.reset()
    agent.sh(f"cat > {ALLOW_FILE}", stdin="".join(f"{ip}/32\n" for ip in ESTATE))
    return agent


def _rid() -> str:
    return str(uuid.uuid4())


def _last(box) -> tuple[str, ...]:
    m = LINE_RE.match(box.log()[-1])
    assert m, box.log()[-1]
    return m.groups()


def test_init_creates_both_chains_with_jumps_at_position_1(box):
    out = box.sh("iptables -w -S INPUT; iptables -w -S FORWARD; ip6tables -w -S INPUT;"
                 " ip6tables -w -S FORWARD").stdout.splitlines()
    assert "-A INPUT -j REFLEX-DROP" in out and "-A FORWARD -j REFLEX-DROP" in out
    assert "-A INPUT -j REFLEX-DROP6" in out and "-A FORWARD -j REFLEX-DROP6" in out
    # Re-running --init is idempotent: still exactly one jump per parent.
    assert box.fw("--init").returncode == 0
    again = box.sh("iptables -w -S INPUT").stdout.splitlines()
    assert again.count("-A INPUT -j REFLEX-DROP") == 1
    assert box.sh("iptables -V").stdout.strip().endswith("(nf_tables)")


@pytest.mark.parametrize("origin", ["null", "empty", "absent"])
def test_add_then_add_again_then_unblock_then_unblock_again(box, origin):
    run_id, exp = _rid(), str(int(time.time()) + 3600)
    first = box.execd("add", run_id, exp, GLOBAL4, origin=origin)
    assert (first.returncode, first.stdout) == (0, "")             # never writes stdout (8.3)
    assert _last(box) == ("add", run_id, GLOBAL4, exp, "inserted")
    assert box.rules() == [f'-A REFLEX-DROP -s {GLOBAL4}/32 -m comment --comment'
                           f' "reflex:{run_id}:exp={exp}" -j DROP']
    assert box.execd("add", run_id, exp, GLOBAL4, origin=origin).returncode == 0
    assert _last(box)[-1] == "already_present" and len(box.rules()) == 1
    assert box.execd("unblock", run_id, "0", GLOBAL4, origin=origin).returncode == 0
    assert _last(box)[-1] == "removed n=1" and box.rules() == []
    assert box.execd("unblock", run_id, "0", GLOBAL4, origin=origin).returncode == 0
    assert _last(box)[-1] == "already_absent"


def test_ipv6_uses_reflex_drop6(box):
    run_id = _rid()
    assert box.execd("add", run_id, "0", GLOBAL6).returncode == 0
    assert box.rules() == [f'-A REFLEX-DROP6 -s {GLOBAL6}/128 -m comment --comment'
                           f' "reflex:{run_id}:exp=0" -j DROP']
    assert box.execd("unblock", run_id, "0", GLOBAL6).returncode == 0
    assert box.rules() == []


def test_unblock_touches_only_its_own_run_and_address(box):
    mine, other = _rid(), _rid()
    box.execd("add", mine, "0", GLOBAL4)
    box.execd("add", other, "0", GLOBAL4)
    box.execd("add", mine, "0", "149.112.112.112")
    assert box.execd("unblock", mine, "0", GLOBAL4).returncode == 0
    assert _last(box)[-1] == "removed n=1"
    left = box.rules()
    assert len(left) == 2 and any(other in r for r in left) and any("149.112.112.112" in r
                                                                    for r in left)


def test_command_delete_is_ignored(box):
    result = box.execd("add", _rid(), "0", GLOBAL4, command="delete")
    assert result.returncode == 0
    assert _last(box)[-1] == "ignored: execd_delete" and box.rules() == []


@pytest.mark.parametrize(("stdin", "reason"), [
    ("not json\n", "bad_input"),
    ('["add"]\n', "bad_input"),
    ('{"command":"add","parameters":{"extra_args":["add","x"]}}\n', "bad_input"),
    ('{"command":"add","parameters":{"extra_args":["add","x",3]}}\n', "bad_input"),
    ('{"command":"add","parameters":"x"}\n', "bad_input"),
    ("", "bad_input"),
])
def test_unusable_input_is_refused(box, stdin, reason):
    result = box.fw(stdin=stdin)
    assert result.returncode == 1 and result.stdout == ""
    assert _last(box)[-1] == f"refused: {reason}" and box.rules() == []


@pytest.mark.parametrize(("mode", "run_id", "exp", "ip", "reason"), [
    ("drop", None, "0", GLOBAL4, "bad_mode"),
    ("add", "not-a-uuid", "0", GLOBAL4, "bad_run_id"),
    ("add", "6A4C2A1E-1B2C-4D3E-8F40-5A6B7C8D9E0F", "0", GLOBAL4, "bad_run_id"),
    ("add", None, "-1", GLOBAL4, "bad_expiry"),
    ("add", None, "12345678901", GLOBAL4, "bad_expiry"),
    ("add", None, "0", "9.9.9.009", "bad_ip"),
    ("add", None, "0", "2620:FE::9", "bad_ip"),
    ("add", None, "0", 167837961, "bad_ip"),
    ("add", None, "0", None, "bad_ip"),
    ("add", None, "0", "198.51.100.7", "not_global"),          # RFC 5737 (P-04 record)
    ("add", None, "0", "100.64.0.10", "not_global"),        # the mesh
    ("add", None, "0", "10.0.0.1", "not_global"),
    ("add", None, "0", "::ffff:9.9.9.9", "not_global"),        # IPv4-mapped
    ("add", None, "0", "8.8.4.4", "allowlisted"),              # estate allowlist (A-26)
    ("unblock", None, "0", "1.0.0.1", "allowlisted"),
])
def test_validation_table_refuses_with_no_iptables_call(box, mode, run_id, exp, ip, reason):
    result = box.execd(mode, run_id or _rid(), exp, ip)
    assert result.returncode == 1 and result.stdout == ""
    assert _last(box)[-1] == f"refused: {reason}"
    assert box.rules() == []


def test_bad_arguments_exit_64(box):
    assert box.fw("--add").returncode == 64
    assert box.fw("--sweep-once", "extra").returncode == 64
    assert box.log() == []


def test_sweep_removes_only_rules_past_exp_plus_30(box):
    now = int(time.time())
    past, recent, future, manual = _rid(), _rid(), _rid(), _rid()
    box.execd("add", past, str(now - 40), GLOBAL4)
    box.execd("add", recent, str(now - 10), "149.112.112.112")
    box.execd("add", future, str(now + 3600), GLOBAL6)
    box.execd("add", manual, "0", "149.112.112.9")
    assert box.fw("--sweep-once").returncode == 0
    left = box.rules()
    assert not any(past in r for r in left)
    assert all(any(r_id in r for r in left) for r_id in (recent, future, manual))
    sweep = [m for m in map(LINE_RE.match, box.log()) if m and m.group(1) == "sweep"]
    assert [(m.group(2), m.group(3), m.group(4), m.group(5)) for m in sweep] == [
        (past, GLOBAL4, str(now - 40), "removed")]


def test_at057_swept_while_reflex_is_away_then_unblock_is_already_absent(box):
    run_id = _rid()
    expired = str(int(time.time()) - 31)
    box.execd("add", run_id, expired, GLOBAL4)
    box.fw("--sweep-once")
    assert box.rules() == []
    assert box.execd("unblock", run_id, "0", GLOBAL4).returncode == 0
    assert _last(box) == ("unblock", run_id, GLOBAL4, "0", "already_absent")


def test_image_files_owners_and_modes(agent):
    out = agent.sh("stat -c '%U:%G %a %n' /var/ossec/active-response/bin/reflex-fw"
                   " /usr/local/sbin/reflex-fw-sweeper /var/ossec/etc/reflex-fw-allow.txt"
                   " /var/ossec/etc/ossec.conf /usr/local/sbin/reflex-entrypoint"
                   " /var/log/reflex-selftest.log").stdout.split("\n")
    assert out[:6] == [
        "root:wazuh 750 /var/ossec/active-response/bin/reflex-fw",
        "root:root 750 /usr/local/sbin/reflex-fw-sweeper",
        "root:wazuh 640 /var/ossec/etc/reflex-fw-allow.txt",
        "root:wazuh 640 /var/ossec/etc/ossec.conf",
        "root:root 755 /usr/local/sbin/reflex-entrypoint",
        "root:root 644 /var/log/reflex-selftest.log",
    ]
    pin = (agent_support.ROOT / "deploy/test-agent/python3.pin").read_text().strip()
    rpm = agent.sh("rpm -q python3 iptables-nft util-linux-core").stdout.split()
    assert rpm == [f"python3-{pin}.{_arch(agent)}", f"iptables-nft-1.8.8-3.amzn2023.0.2.{_arch(agent)}",
                   f"util-linux-core-2.37.4-1.amzn2023.0.7.{_arch(agent)}"]
    assert agent.sh("command -v flock").returncode == 0
    assert agent.sh("rpm -q iptables-legacy").returncode != 0      # nft backend only (P-03.1)


def _arch(agent) -> str:
    return agent.sh("uname -m").stdout.strip()


def test_image_config_is_the_spec_entrypoint_with_no_cmd(agent_image):
    out = agent_support.run("docker", "image", "inspect", "--format",
                            "{{json .Config.Entrypoint}} {{json .Config.Cmd}}", agent_image).stdout
    assert out.strip() == '["/usr/local/sbin/reflex-entrypoint"] null'


def test_entrypoint_wrapper_inits_chains_and_runs_the_sweeper(agent_image):
    """The real entrypoint: --init, the supervised sweeper loop, then the base image's /init."""
    name = f"reflex-pytest-entry-{uuid.uuid4().hex[:8]}"
    agent_support.run("docker", "run", "-d", "--rm", "--name", name, "--cap-add", "NET_ADMIN",
                      "--network", "none", agent_image, check=True)
    try:
        exec_ = ("docker", "exec", "-i", name)
        deadline = time.time() + 60
        while time.time() < deadline:
            if "REFLEX-DROP" in agent_support.run(*exec_, "iptables", "-w", "-S", "INPUT").stdout:
                break
            time.sleep(1)
        run_id = _rid()
        msg = json.dumps({"command": "add", "parameters": {
            "extra_args": ["add", run_id, str(int(time.time()) - 31)],
            "alert": {"data": {"srcip": "9.9.9.9"}}}}) + "\n"
        assert agent_support.run(*exec_, agent_support.REFLEX_FW, stdin=msg).returncode == 0
        # The wrapper's loop runs the sweeper every 15 s: gone within one interval plus slack.
        deadline = time.time() + 40
        while time.time() < deadline:
            if run_id not in agent_support.run(*exec_, "iptables", "-w", "-S",
                                               "REFLEX-DROP").stdout:
                break
            time.sleep(2)
        else:
            pytest.fail("the supervised sweeper did not remove the expired rule within 40 s")
        log = agent_support.run(*exec_, "cat", agent_support.AR_LOG).stdout
        assert f"reflex-fw: sweep run={run_id} ip=9.9.9.9" in log
        procs = agent_support.run(*exec_, "ps", "-eo", "args").stdout
        assert "reflex-fw-sweeper" in procs and "s6-svscan" in procs
    finally:
        agent_support.run("docker", "rm", "-f", name)
