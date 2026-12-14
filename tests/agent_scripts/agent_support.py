"""Shared helpers for the test-agent tests (spec 8, 13.2): the image and throwaway containers.

``reflex-test-agent:ci`` is the image the WP-19 done-check and CI build with
``docker build -f deploy/test-agent/Dockerfile --build-arg PYTHON3_PIN=... -t reflex-test-agent:ci .``;
the session fixture runs that same build first (a no-op on an unchanged tree), so no test skips on a
machine with Docker and no stale image is ever tested. Without Docker the tests skip locally and fail in CI (CI=true), like the WP-11 deploy tests.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
IMAGE = os.environ.get("REFLEX_TEST_AGENT_CI_IMAGE", "reflex-test-agent:ci")
REFLEX_FW = "/var/ossec/active-response/bin/reflex-fw"
AR_LOG = "/var/ossec/logs/active-responses.log"


def docker_ok() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "info"], capture_output=True, timeout=60).returncode == 0


def run(*argv: str, stdin: str | None = None, timeout: int = 120,
        check: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(list(argv), input=stdin, capture_output=True, text=True,
                          timeout=timeout, check=check)


@pytest.fixture(scope="session")
def agent_image() -> str:
    if not docker_ok():
        if os.environ.get("CI") == "true":
            pytest.fail("docker is required for the WP-19 test-agent tests in CI")
        pytest.skip("docker not available")
    # Always (re)build: the layer cache makes an unchanged tree a no-op, and a stale image can never
    # stand in for the scripts under test.
    pin = (ROOT / "deploy" / "test-agent" / "python3.pin").read_text(encoding="utf-8").strip()
    built = run("docker", "build", "-q", "-f", str(ROOT / "deploy" / "test-agent" / "Dockerfile"),
                "--build-arg", f"PYTHON3_PIN={pin}", "-t", IMAGE, str(ROOT), timeout=1200)
    assert built.returncode == 0, built.stderr[-2000:]
    return IMAGE


class Agent:
    """One throwaway container of the test-agent image with NET_ADMIN, kept idle by ``sleep``."""

    def __init__(self, image: str) -> None:
        self.name = f"reflex-pytest-agent-{uuid.uuid4().hex[:10]}"
        run("docker", "run", "-d", "--rm", "--name", self.name, "--cap-add", "NET_ADMIN",
            "--network", "none", "--entrypoint", "/bin/sleep", image, "3600", check=True)

    def sh(self, script: str, stdin: str | None = None, timeout: int = 60):
        return run("docker", "exec", "-i", self.name, "/bin/sh", "-c", script, stdin=stdin,
                   timeout=timeout)

    def fw(self, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
        return run("docker", "exec", "-i", self.name, REFLEX_FW, *args, stdin=stdin)

    def execd(self, mode: str, run_id: str, exp: str, ip, *, command: str = "add",
              origin: object = "null") -> subprocess.CompletedProcess:
        """Invoke reflex-fw as execd does (P-04.2): no arguments, one JSON line on stdin."""
        msg: dict = {"version": 1, "command": command,
                     "parameters": {"extra_args": [mode, run_id, exp],
                                    "alert": {"data": {"srcip": ip}},
                                    "program": "active-response/bin/reflex-fw"}}
        if origin == "null":
            msg["origin"] = {"name": None, "module": "wazuh-execd"}
        elif origin == "empty":
            msg["origin"] = {"name": "", "module": "wazuh-execd"}
        return self.fw(stdin=json.dumps(msg) + "\n")

    def rules(self) -> list[str]:
        out = self.sh("iptables -w -S REFLEX-DROP; ip6tables -w -S REFLEX-DROP6").stdout
        return [line for line in out.splitlines() if line.startswith("-A ")]

    def log(self) -> list[str]:
        out = self.sh(f"cat {AR_LOG} 2>/dev/null || true").stdout
        return [line for line in out.splitlines() if " reflex-fw: " in line]

    def reset(self) -> None:
        self.sh("iptables -w -F REFLEX-DROP 2>/dev/null; ip6tables -w -F REFLEX-DROP6 2>/dev/null;"
                f" : > {AR_LOG}")

    def stop(self) -> None:
        run("docker", "rm", "-f", self.name)


@pytest.fixture(scope="module")
def agent(agent_image: str) -> Iterator[Agent]:
    box = Agent(agent_image)
    try:
        init = box.fw("--init")
        assert init.returncode == 0, init.stderr
        yield box
    finally:
        box.stop()
