"""install-integration.sh and render-intake-key.sh on a stand-in Wazuh host layout (spec 9.1, 9.5, 9.6).

[REQ-WAZ-002, REQ-WAZ-003, REQ-WAZ-004, REQ-WAZ-005] Runs ``hi_install_driver.py``
as root in the pinned ``python:3.10-slim`` image with fake ``docker`` and
``infisical`` commands: the install refuses without its confirmation flag, on a
``custom-n8n`` hash that differs from the AT-009 baseline, on a host path that is
not the container's persistent mount and on a wazuh uid mismatch; a key-render
failure stops it before any manager file changes; a good run installs every file
with the 9.1/1.9 owners and modes, writes the active ring entry only, inserts the
``custom-reflex`` block right after an unchanged ``custom-n8n`` block without
changing the config file's inode, and a re-run changes nothing.
"""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest
from cr_harness import PY310_IMAGE, ROOT

pytestmark = [pytest.mark.at("AT-055")]


def test_install_and_render_scripts():
    docker = shutil.which("docker")
    assert docker, "docker is required to run the Wazuh host install scripts as root in a container"
    proc = subprocess.run(
        [docker, "run", "--rm", "--network", "none",
         "-v", f"{ROOT / 'wazuh'}:/t/wazuh:ro", "-v", f"{ROOT / 'deploy'}:/t/deploy:ro",
         "-v", f"{ROOT / 'tests'}:/t/tests:ro",
         PY310_IMAGE, "python", "-I", "/t/tests/integration_script/hi_install_driver.py"],
        capture_output=True, text=True, timeout=300, check=False)
    assert proc.returncode == 0, proc.stderr[-3000:]
    checks = json.loads(proc.stdout.strip().splitlines()[-1])
    failed = [name for name, ok in checks.items() if not ok]
    assert not failed, failed
    assert len(checks) == 29


def test_install_refuses_without_confirmation_locally(tmp_path):
    """No flag: exit 1 before reading or writing anything (no docker, no root needed)."""
    proc = subprocess.run(["bash", str(ROOT / "deploy" / "wazuh-host" / "install-integration.sh")],
                          capture_output=True, text=True, timeout=30, check=False,
                          cwd=tmp_path)
    assert proc.returncode == 1
    assert "refusing to run without --confirm-manager-change" in proc.stderr
    assert list(tmp_path.iterdir()) == []


def test_render_symlink_per_spec_2_1():
    link = ROOT / "scripts" / "wazuh-host" / "render-intake-key.sh"
    assert link.is_symlink()
    assert link.resolve() == (ROOT / "deploy" / "wazuh-host" / "render-intake-key.sh").resolve()
