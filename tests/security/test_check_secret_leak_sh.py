"""``scripts/security/check-secret-leak.sh`` tree scans (spec 10.4) [REQ-SEC-009, REQ-CISO-013].

Reflex host leakcanary, 2026-12-14: a scanned tree without a match made grep exit 1, xargs exit 123 (GNU;
1 on BSD) and, under ``pipefail``, the whole scan abort with that code before it reported the
remaining locations. An empty tree did the same on GNU xargs, which runs grep once on stdin.
These run the script unmodified in ``--host wazuh`` mode (no Docker), on directories of our own.
"""

from __future__ import annotations

import secrets
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "security" / "check-secret-leak.sh"

pytestmark = [pytest.mark.at("AT-020")]


@pytest.fixture
def scan(tmp_path: Path):
    secret = secrets.token_urlsafe(24)
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "value").write_text(secret + "\n")

    def run(data: Path, shm: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [
                "bash",
                str(SCRIPT),
                "--host",
                "wazuh",
                "--secrets-dir",
                str(secrets_dir),
                "--n8n-data",
                str(data),
                "--nginx-log-dir",
                str(tmp_path / "absent"),
                "--integrations-log",
                str(tmp_path / "absent.log"),
                "--tmp",
                "-",
                "--shm",
                str(shm),
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )

    run.secret = secret  # type: ignore[attr-defined]
    return run


def lines(result: subprocess.CompletedProcess, prefix: str) -> list[str]:
    return [ln.split()[1] for ln in result.stdout.splitlines() if ln.startswith(prefix)]


def test_trees_without_a_match_and_empty_trees_scan_clean(scan, tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    for n in range(50):
        (data / f"f{n}.log").write_text(f"line {n}\n")
    shm = tmp_path / "shm"
    shm.mkdir()
    result = scan(data, shm)
    assert result.returncode == 0, result.stdout + result.stderr
    assert lines(result, "ok") == ["n8n-data", "workflow-exports", "repo", "shm"]
    assert "RESULT: 0 findings" in result.stdout


def test_a_hit_in_one_file_is_reported_and_every_location_still_scanned(scan, tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    for n in range(50):
        (data / f"f{n}.log").write_text(f"line {n}\n")
    (data / "leak.log").write_text(f"oops {scan.secret}\n")
    shm = tmp_path / "shm"
    shm.mkdir()
    result = scan(data, shm)
    assert result.returncode == 1, result.stdout + result.stderr
    assert lines(result, "HIT") == ["n8n-data"]
    assert lines(result, "ok") == ["workflow-exports", "repo", "shm"]
    assert scan.secret not in result.stdout + result.stderr
