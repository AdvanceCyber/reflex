"""deploy/reflex-host/reflex-netfilter.sh and the CSF hook (spec 1.7, A-02) [REQ-CISO-017, REQ-OPS-011].

The script runs unmodified as root in a throwaway container with a stateful
fake ``iptables`` first on ``PATH`` (rules kept in a JSON file), seeded with
the Reflex host's pre-existing DOCKER-USER rules as recorded by H2-D. Checks idempotent
apply, check, remove, the missing-DOCKER-USER escalation and that existing
rules are never touched. Supports AT-078 (the live co-tenant test at WP-24).
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import deploy_support
import pytest
from deploy_support import H2

# Shared fixtures (deploy_support), bound here so pytest finds them.
base_image = deploy_support.base_image
docker_required = deploy_support.docker_required

pytestmark = [pytest.mark.wp11, pytest.mark.at("AT-078")]

FAKE_IPTABLES = r"""#!/usr/local/bin/python3 -I
import json, sys
STATE = "/state/iptables.json"
state = json.load(open(STATE))
args = [a for a in sys.argv[1:] if a != "-w"]
with open("/state/calls.jsonl", "a") as fh:
    fh.write(json.dumps(args) + "\n")
def save():
    json.dump(state, open(STATE, "w"), indent=1)
op = args[0]
if op == "-nL":
    sys.exit(0 if args[1] in state else 1)
chain = args[1]
rule = args[2:]
if op == "-N":
    if chain in state:
        print(f"iptables: Chain already exists.", file=sys.stderr); sys.exit(1)
    state[chain] = []; save(); sys.exit(0)
if chain not in state:
    print(f"iptables: No chain/target/match by that name.", file=sys.stderr); sys.exit(1)
if op == "-F":
    state[chain] = []; save(); sys.exit(0)
if op == "-X":
    if state[chain]:
        sys.exit(1)
    del state[chain]; save(); sys.exit(0)
if op == "-A":
    state[chain].append(rule); save(); sys.exit(0)
if op == "-I":
    pos = 1
    if rule and rule[0].isdigit():
        pos, rule = int(rule[0]), rule[1:]
    state[chain].insert(pos - 1, rule); save(); sys.exit(0)
if op == "-C":
    sys.exit(0 if rule in state[chain] else 1)
if op == "-D":
    if rule in state[chain]:
        state[chain].remove(rule); save(); sys.exit(0)
    sys.exit(1)
print("fake iptables: unsupported " + op, file=sys.stderr); sys.exit(2)
"""

# H2-D (preflight 2026-12-13): DOCKER-USER already holds OO-GUARD for 5080 and a bridge DROP.
H2_DOCKER_USER = [
    ["-p", "tcp", "--dport", "5080", "-j", "OO-GUARD"],
    ["-i", "br-945c13a82d24", "-j", "DROP"],
    ["-j", "RETURN"],
]
H2_INPUT = [["-i", "lo", "-j", "ACCEPT"]]
# The Reflex host's CSF OUTPUT (policy DROP) accepts Docker egress only for 172.16.0.0/12 (csfpost.sh, 2026-12-14).
H2_OUTPUT = [["-d", "172.16.0.0/12", "-j", "ACCEPT"], ["-o", "wt0", "-j", "ACCEPT"]]
# Erratum E-14: the host reaches the edge network on 8470/8472 (docker-proxy for the loopback publishes).
EDGE_OUT = ["-d", "10.247.72.0/24", "-p", "tcp", "-m", "multiport", "--dports", "8470,8472", "-j", "ACCEPT"]
MATCH = [
    "-p",
    "tcp",
    "-m",
    "conntrack",
    "--ctstate",
    "NEW",
    "--ctorigdst",
    "100.64.0.10",
    "--ctorigdstport",
    "8470",
]


def initial(docker_user: bool = True) -> dict:
    state = {"INPUT": [list(r) for r in H2_INPUT], "OUTPUT": [list(r) for r in H2_OUTPUT],
             "OO-GUARD": [["-j", "RETURN"]]}
    if docker_user:
        state["DOCKER-USER"] = [list(r) for r in H2_DOCKER_USER]
    return state


# Site values (deploy/site.env.example), given through the environment.
SITE = {"REFLEX_MESH_IP": "100.64.0.10", "REFLEX_ENGINE_MESH_IP": "100.64.0.20",
        "REFLEX_MESH_IF": "wt0", "REFLEX_SITE_ENV": "/nonexistent/site.env"}


def run(tmp_path: Path, image: str, modes: list[str], state: dict) -> tuple[list, dict]:
    bin_dir, st = tmp_path / "bin", tmp_path / "state"
    bin_dir.mkdir(exist_ok=True)
    st.mkdir(exist_ok=True)
    (bin_dir / "iptables").write_text(FAKE_IPTABLES)
    (bin_dir / "iptables").chmod(0o755)
    (st / "iptables.json").write_text(json.dumps(state))
    script = "; ".join(
        f'rc=0; /rh/reflex-netfilter.sh {m} 2>>/state/err || rc=$?; echo "$rc" >> /state/rcs'
        for m in modes
    )
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{H2}:/rh:ro",
            "-v",
            f"{bin_dir}:/fake:ro",
            "-v",
            f"{st}:/state",
            "-e",
            "PATH=/fake:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            *[a for k, v in SITE.items() for a in ("-e", f"{k}={v}")],
            image,
            "bash",
            "-c",
            script,
        ],
        check=True,
        capture_output=True,
        timeout=120,
    )
    rcs = [int(x) for x in (st / "rcs").read_text().split()]
    final = json.loads((st / "iptables.json").read_text())
    final["_stderr"] = (st / "err").read_text() if (st / "err").exists() else ""
    return rcs, final


def test_apply_is_idempotent_and_leaves_existing_rules(tmp_path, base_image):
    rcs, st = run(tmp_path, base_image, ["apply", "apply", "check"], initial())
    assert rcs == [0, 0, 0]
    assert st["DOCKER-USER"][0] == MATCH + ["-j", "REFLEX-8470"]
    assert st["DOCKER-USER"][1:] == H2_DOCKER_USER
    assert st["REFLEX-8470"] == [
        ["-i", "wt0", "-s", "100.64.0.20", "-j", "RETURN"],
        ["-j", "DROP"],
    ]
    drops = [r for r in st["INPUT"] if r[-1] == "DROP"]
    assert sorted(drops) == sorted(
        [
            ["-i", "docker0", "-p", "tcp", "-d", "100.64.0.10", "--dport", "8470", "-j", "DROP"],
            ["-i", "br+", "-p", "tcp", "-d", "100.64.0.10", "--dport", "8470", "-j", "DROP"],
        ]
    )
    assert st["INPUT"][2:] == H2_INPUT  # inserted first, the existing rule untouched
    assert st["OO-GUARD"] == [["-j", "RETURN"]]
    assert st["OUTPUT"] == [EDGE_OUT] + H2_OUTPUT  # E-14: inserted once, first; CSF rules untouched


def test_check_fails_without_the_edge_output_rule(tmp_path, base_image):
    state = initial()
    rcs, st = run(tmp_path, base_image, ["apply"], state)
    st.pop("_stderr")
    st["OUTPUT"] = [r for r in st["OUTPUT"] if r != EDGE_OUT]
    rcs, _ = run(tmp_path, base_image, ["check"], st)
    assert rcs == [0, 1]  # run() appends to one rcs file: the apply, then the check


def test_check_fails_before_apply(tmp_path, base_image):
    rcs, _ = run(tmp_path, base_image, ["check"], initial())
    assert rcs[0] != 0


def test_remove_restores_the_original_rules(tmp_path, base_image):
    rcs, st = run(tmp_path, base_image, ["apply", "remove", "remove"], initial())
    assert rcs == [0, 0, 0]
    st.pop("_stderr")
    assert st == initial()


def test_missing_docker_user_chain_escalates_without_changes(tmp_path, base_image):
    rcs, st = run(tmp_path, base_image, ["apply"], initial(docker_user=False))
    assert rcs == [2]
    assert "DOCKER-USER chain missing" in st["_stderr"]
    st.pop("_stderr")
    assert st == initial(docker_user=False)


def test_unknown_mode(tmp_path, base_image):
    rcs, _ = run(tmp_path, base_image, ["flush"], initial())
    assert rcs == [64]


def test_script_takes_every_address_from_site_config():
    text = (H2 / "reflex-netfilter.sh").read_text(encoding="utf-8")
    for key in ("REFLEX_MESH_IP", "REFLEX_ENGINE_MESH_IP", "REFLEX_MESH_IF"):
        assert f"$(site {key})" in text, key
    assert not re.search(r"\b100\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text)


def test_script_refuses_without_site_values(tmp_path, base_image):
    saved = dict(SITE)
    SITE.pop("REFLEX_ENGINE_MESH_IP")
    try:
        rcs, st = run(tmp_path, base_image, ["apply"], initial())
    finally:
        SITE.clear()
        SITE.update(saved)
    assert rcs == [78] and "REFLEX_ENGINE_MESH_IP is not set" in st.pop("_stderr") and st == initial()


def test_csf_hook_file_and_deploy_append_rule():
    lines = [
        ln
        for ln in (H2 / "csfpost-reflex.sh").read_text().splitlines()
        if ln and not ln.startswith("#")
    ]
    assert lines == ["/usr/local/sbin/reflex-netfilter.sh apply"]
    deploy = (H2 / "deploy.sh").read_text(encoding="utf-8")
    assert "CSF_HOOK=$(sed -n 's/^REFLEX_CSF_HOOK=//p' \"$SITE_ENV\" | tail -n 1)" in deploy
    assert 'printf \'%s\\n\' "$CSF_LINE" >> "$CSF_HOOK"' in deploy  # appended
    assert 'grep -qxF "$CSF_LINE" "$CSF_HOOK"' in deploy  # idempotent
    assert '> "$CSF_HOOK"' not in deploy.replace('>> "$CSF_HOOK"', "")  # never replaced
