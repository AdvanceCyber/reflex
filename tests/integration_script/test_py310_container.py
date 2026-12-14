"""AT-055 L: custom-reflex under Python 3.10 in a clean container, as uid 999 (spec 9.1, 9.2).

Runs ``py310_driver.py`` in the official ``python:3.10-slim`` image pinned by
digest: the shipped wrapper execs the shipped script with ``-I`` from the
manager's interpreter path, as the Wazuh host's ``wazuh`` uid/gid 999 (check P-02.4),
against a mock whose MAC check is independent of the script. A clean stdlib-only
3.10 interpreter is the proof that the script needs nothing the manager's bundled
Python lacks.
"""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest
from cr_harness import PY310_IMAGE, ROOT

pytestmark = [pytest.mark.at("AT-055")]


def test_custom_reflex_in_python_3_10_container():
    docker = shutil.which("docker")
    assert docker, "docker is required for the Python 3.10 container proof (spec 13.2)"
    proc = subprocess.run(
        [docker, "run", "--rm", "--network", "none",
         "-v", f"{ROOT / 'wazuh'}:/t/wazuh:ro", "-v", f"{ROOT / 'tests'}:/t/tests:ro",
         PY310_IMAGE, "python", "-I", "/t/tests/integration_script/py310_driver.py"],
        capture_output=True, text=True, timeout=300, check=False)
    assert proc.returncode == 0, proc.stderr[-2000:]
    checks = json.loads(proc.stdout.strip().splitlines()[-1])
    failed = [name for name, ok in checks.items() if not ok]
    assert not failed, failed
    assert len(checks) == 15
