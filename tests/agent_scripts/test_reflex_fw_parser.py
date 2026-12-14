"""``reflex-fw`` rule parsing on both ``-S`` comment forms, and the static agent files (spec 8.2, 8.3,
8.4) [REQ-AR-001, REQ-RB-006, REQ-TEST-001, REQ-WAZ-007].

The quoting of ``--comment`` in ``iptables -S`` output is the one detail that differs between iptables
versions (8.3). The image's ``iptables-nft`` 1.8.8 prints the quoted form (P-03.1, and the container
tests in ``test_reflex_fw.py``); the unquoted form cannot be produced there, so the script is loaded
on the host with its ``ipt`` runner replaced by a recorder that serves a listing in either form.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.at("AT-057"), pytest.mark.wp19]

ROOT = Path(__file__).resolve().parents[2]
RUN = "6a4c2a1e-1b2c-4d3e-8f40-5a6b7c8d9e0f"
OTHER = "0b8e7f6a-5d4c-4b3a-9f2e-1d0c9b8a7f6e"


@pytest.fixture
def fw(tmp_path, monkeypatch):
    loader = importlib.machinery.SourceFileLoader(
        "reflex_fw_under_test", str(ROOT / "wazuh" / "active-response" / "reflex-fw"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    monkeypatch.setattr(module, "LOG", str(tmp_path / "active-responses.log"))
    monkeypatch.setattr(module, "LOCK", str(tmp_path / "reflex-fw.lock"))
    allow = tmp_path / "reflex-fw-allow.txt"
    allow.write_text("# test estate\n8.8.4.4/32  # a\n1.0.0.0/24\n")
    monkeypatch.setattr(module, "ALLOW", str(allow))
    return module


class Recorder:
    def __init__(self, listing: str) -> None:
        self.listing = listing
        self.calls: list[list[str]] = []

    def __call__(self, args):
        self.calls.append(list(args))
        out = self.listing if "-S" in args else ""
        return subprocess.CompletedProcess(args, 0, out, "")


@pytest.mark.parametrize("quote", ['"', ""], ids=["quoted", "unquoted"])
def test_unblock_parses_both_comment_forms(fw, monkeypatch, quote):
    listing = (f"-N REFLEX-DROP\n"
               f"-A REFLEX-DROP -s 9.9.9.9/32 -m comment --comment {quote}reflex:{RUN}:exp=5{quote}"
               f" -j DROP\n"
               f"-A REFLEX-DROP -s 9.9.9.9/32 -m comment --comment {quote}reflex:{OTHER}:exp=5{quote}"
               f" -j DROP\n")
    rec = Recorder(listing)
    monkeypatch.setattr(fw, "ipt", rec)
    import ipaddress

    assert fw.do_unblock(RUN, "0", ipaddress.ip_address("9.9.9.9")) == 0
    deletes = [c for c in rec.calls if "-D" in c]
    assert deletes == [["iptables", "-w", "-D", "REFLEX-DROP", "-s", "9.9.9.9/32", "-m", "comment",
                        "--comment", f"reflex:{RUN}:exp=5", "-j", "DROP"]]
    assert all(isinstance(c, list) for c in rec.calls)          # argument arrays, never a shell


@pytest.mark.parametrize("quote", ['"', ""], ids=["quoted", "unquoted"])
def test_sweep_parses_both_comment_forms(fw, monkeypatch, quote):
    listing = (f"-A REFLEX-DROP -s 9.9.9.9/32 -m comment --comment {quote}reflex:{RUN}:exp=100"
               f"{quote} -j DROP\n"
               f"-A REFLEX-DROP -s 9.9.9.8/32 -m comment --comment {quote}reflex:{OTHER}:exp=0{quote}"
               f" -j DROP\n"
               f"-A REFLEX-DROP -s 9.9.9.7/32 -m comment --comment {quote}not-reflex{quote} -j DROP\n")
    rec = Recorder(listing)
    monkeypatch.setattr(fw, "ipt", rec)
    assert fw.sweep_once(now=131) == 0          # 100 + 30 < 131
    deletes = [c for c in rec.calls if "-D" in c and c[0] == "iptables"]
    assert [c[5] for c in deletes] == ["9.9.9.9/32"]
    rec.calls.clear()
    fw.sweep_once(now=130)                       # 100 + 30 is not < 130: kept
    assert not [c for c in rec.calls if "-D" in c]


def test_only_the_two_chains_and_four_jumps_are_touched(fw, monkeypatch):
    rec_init = []

    def failing_check(args):
        rec_init.append(list(args))
        return subprocess.CompletedProcess(args, 1 if "-C" in args else 0, "", "")

    monkeypatch.setattr(fw, "ipt", failing_check)
    assert fw.init_chains() == 0
    chains = {a[a.index("-j") + 1] for a in rec_init if "-j" in a} | {
        a[3] for a in rec_init if a[2] == "-N"}
    assert chains == {"REFLEX-DROP", "REFLEX-DROP6"}
    parents = {a[3] for a in rec_init if a[2] in ("-C", "-I")}
    assert parents == {"INPUT", "FORWARD"}
    assert all(a[4] == "1" for a in rec_init if a[2] == "-I")


def test_ossec_conf_localfile_equals_the_canonical_fragment_byte_for_byte():
    conf = (ROOT / "deploy" / "test-agent" / "ossec-agent.conf").read_bytes()
    fragment = (ROOT / "wazuh" / "agent" / "test-agent-localfile.xml").read_bytes()
    assert fragment in conf
    assert conf.count(b"<localfile>") == 1


def test_agent_config_facts():
    conf = (ROOT / "deploy" / "test-agent" / "ossec-agent.conf").read_text(encoding="utf-8")
    assert "<address>100.64.0.20</address>" in conf
    assert "<protocol>tcp</protocol>" in conf
    assert "<enabled>no</enabled>                 <!-- keys come from manage_agents import" in conf
    assert "<active-response>\n    <disabled>no</disabled>" in conf
    # P-03.2: /init does not regenerate ossec.conf, so the file holds no placeholder to substitute.
    assert "CHANGE_" not in conf


def test_shipped_allowlist_is_site_configuration_with_no_entries():
    lines = [ln.split("#", 1)[0].strip() for ln in
             (ROOT / "deploy" / "test-agent" / "reflex-fw-allow.txt").read_text().splitlines()]
    assert [ln for ln in lines if ln] == []


def test_allowlisted_reads_the_allow_file(fw):
    assert fw.allowlisted(__import__("ipaddress").ip_address("8.8.4.4"))
    assert fw.allowlisted(__import__("ipaddress").ip_address("1.0.0.77"))
    assert not fw.allowlisted(__import__("ipaddress").ip_address("9.9.9.9"))


def test_reflex_host_anchor_localfile_fragment():
    text = (ROOT / "wazuh" / "agent" / "reflex-host-anchor-localfile.xml").read_text()
    assert text == ("<localfile>\n  <log_format>syslog</log_format>\n"
                    "  <location>/var/log/reflex/anchor.log</location>\n</localfile>\n")


def test_dockerfile_matches_spec_8_1():
    text = (ROOT / "deploy" / "test-agent" / "Dockerfile").read_text()
    import json

    lock = json.loads((ROOT / "deploy" / "reflex-host" / "image-lock.json").read_text())
    digest = lock["digests"]["wazuh_agent"]["digest"]
    assert f"FROM wazuh/wazuh-agent:4.14.11@{digest}\n" in text
    assert 'iptables-nft-1.8.8-3.amzn2023.0.2 util-linux-core-2.37.4-1.amzn2023.0.7 "python3-${PYTHON3_PIN}"' in text
    assert 'test -n "${PYTHON3_PIN}"' in text
    # Erratum E-05: AL2023 security updates from one pinned, immutable release, never "latest".
    assert "dnf upgrade -y --security --releasever=2023.12.20261211 \\\n" in text
    assert "dnf install -y --releasever=2023.12.20261211 \\\n" in text
    assert "releasever=latest" not in text
    assert 'rpm -q iptables-nft-1.8.8-3.amzn2023.0.2 util-linux-core-2.37.4-1.amzn2023.0.7 "python3-${PYTHON3_PIN}"' in text
    assert 'ENTRYPOINT ["/usr/local/sbin/reflex-entrypoint"]' in text
    assert "\nCMD" not in text


def test_compose_file_matches_spec_1_4():
    text = (ROOT / "deploy" / "test-agent" / "compose.yaml").read_text()
    for needle in ("name: reflex-test-agent", "${REFLEX_TEST_AGENT_IMAGE:?set by setup.sh}",
                   "container_name: reflex-test-agent", "hostname: reflex-test-01",
                   "cap_add: [NET_ADMIN]", 'security_opt: ["no-new-privileges:true"]',
                   "networks: [agentnet]", "restart: unless-stopped",
                   "/opt/reflex-test-agent/client.keys:/var/ossec/etc/client.keys:ro"):
        assert needle in text
    assert not [ln for ln in text.splitlines() if ln.strip().startswith("network_mode")]
