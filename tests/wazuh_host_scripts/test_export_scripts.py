"""Edge cases of the Wazuh host export scripts (spec 12.6, 12.7, 13.9) [REQ-OPS-008, REQ-CISO-006, REQ-CISO-022]:
window bounds, missing rotated days, rotated copies, argument errors and the output file contract.
"""

from __future__ import annotations

import gzip
import json
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [pytest.mark.at("AT-007"), pytest.mark.wp19]

ROOT = Path(__file__).resolve().parents[2]
LOGS = ROOT / "tests" / "fixtures" / "wazuh_exports" / "logs"
SCRIPTS = ROOT / "scripts" / "wazuh-host"
ALL = ("export-alerts.py", "export-n8n-delivered.py", "export-api-log.py")


def run(script: str, start: str, end: str, logs: Path, out: Path, *extra: str):
    done = subprocess.run([sys.executable, "-I", str(SCRIPTS / script), "--from", start, "--to", end,
                           "--logs-dir", str(logs), "--out-dir", str(out), *extra],
                          capture_output=True, text=True, timeout=60)
    rows: list[str] = []
    if done.returncode == 0:
        path, _ = done.stdout.split()
        rows = Path(path).read_text(encoding="utf-8").splitlines()
    return done, rows


# ------------------------------------------------------------------ window bounds


def test_alerts_window_ends_120_seconds_before_to(tmp_path):
    # Last level-10 alert of the gz day: 2026-12-13T23:57:36.165Z.
    _, inside = run("export-alerts.py", "2026-12-13T23:57:36Z", "2026-12-13T23:59:37Z", LOGS, tmp_path)
    _, outside = run("export-alerts.py", "2026-12-13T23:57:36Z", "2026-12-13T23:59:36Z", LOGS, tmp_path)
    assert [json.loads(r)["timestamp"] for r in inside] == ["2026-12-13T23:57:36.165+0000"]
    assert outside == []


def test_anchor_window_is_the_full_window(tmp_path):
    # Anchor alert at 2026-12-13T23:54:58.362Z; no 120 s lag for --anchors.
    _, rows = run("export-alerts.py", "2026-12-13T23:54:58Z", "2026-12-13T23:54:59Z", LOGS, tmp_path, "--anchors")
    assert len(rows) == 1 and rows[0].startswith("reflex-anchor seq=")


def test_alerts_window_crossing_midnight_reads_both_days(tmp_path):
    done, rows = run("export-alerts.py", "2026-12-13T23:57:00Z", "2026-12-14T00:05:00Z", LOGS, tmp_path)
    assert done.returncode == 0, done.stderr
    days = {json.loads(r)["timestamp"][:10] for r in rows}
    assert days == {"2026-12-13", "2026-12-14"}


def test_n8n_window_is_inclusive_on_both_ends(tmp_path):
    _, rows = run("export-n8n-delivered.py", "2026-12-13T23:53:19Z", "2026-12-13T23:57:29Z", LOGS, tmp_path)
    assert [json.loads(r)["ts"] for r in rows] == ["2026-12-13T23:53:19Z", "2026-12-13T23:57:29Z"]


# ------------------------------------------------------------------ missing and rotated files


def test_alerts_missing_rotated_day_exits_1(tmp_path):
    done, _ = run("export-alerts.py", "2026-12-12T23:00:00Z", "2026-12-14T00:05:00Z", LOGS, tmp_path)
    assert done.returncode == 1 and "2026-12-12" in done.stderr


def test_alerts_missing_live_file_exits_1(tmp_path):
    logs = tmp_path / "logs"
    shutil.copytree(LOGS, logs)
    (logs / "alerts" / "alerts.json").unlink()
    done, _ = run("export-alerts.py", "2026-12-13T00:00:00Z", "2026-12-14T00:05:00Z", logs, tmp_path / "o")
    assert done.returncode == 1


def test_api_missing_rotated_day_exits_1(tmp_path):
    done, _ = run("export-api-log.py", "2026-12-12T23:00:00Z", "2026-12-14T00:05:00Z", LOGS, tmp_path)
    assert done.returncode == 1 and "2026-12-12" in done.stderr


def test_n8n_reads_rotated_copies(tmp_path):
    logs = tmp_path / "logs"
    shutil.copytree(LOGS, logs)
    older = "2026/12/12 10:00:00 custom-n8n: Alert 5712 (level 10) sent to n8n: 200\n"
    (logs / "integrations.log.1").write_text(older)
    with gzip.open(logs / "integrations.log.2.gz", "wt") as fh:
        fh.write("2026/12/11 10:00:00 custom-n8n: Alert 5713 (level 11) sent to n8n: 200\n")
    done, rows = run("export-n8n-delivered.py", "2026-12-11T00:00:00Z", "2026-12-14T00:05:00Z", logs, tmp_path / "o")
    assert done.returncode == 0, done.stderr
    ids = [json.loads(r)["rule_id"] for r in rows]
    assert "5712" in ids and "5713" in ids


# ------------------------------------------------------------------ arguments and output


@pytest.mark.parametrize("script", ALL)
@pytest.mark.parametrize("bad", [("2026-12-13", "2026-12-14T00:00:00Z"),       # no time
                                 ("2026-12-13T00:00:00", "2026-12-14T00:00:00Z"),  # no offset
                                 ("2026-12-14T00:00:00Z", "2026-12-13T00:00:00Z"),  # reversed
                                 ("2026-12-13T00:00:00Z", "2026-12-13T00:00:00Z")])  # empty
def test_bad_windows_exit_64(tmp_path, script, bad):
    done, _ = run(script, bad[0], bad[1], LOGS, tmp_path)
    assert done.returncode == 64


@pytest.mark.parametrize("script", ALL)
def test_output_is_0640_unique_and_reports_its_count(tmp_path, script):
    first, rows = run(script, "2026-12-13T00:00:00Z", "2026-12-14T00:05:00Z", LOGS, tmp_path)
    second, _ = run(script, "2026-12-13T00:00:00Z", "2026-12-14T00:05:00Z", LOGS, tmp_path)
    assert first.returncode == 0 and second.returncode == 0
    p1, n1 = first.stdout.split()
    p2, _ = second.stdout.split()
    assert p1 != p2, "a second run never overwrites the first output"
    assert stat.S_IMODE(Path(p1).stat().st_mode) == 0o640
    assert int(n1) == len(rows)
    assert Path(p1).parent == tmp_path


@pytest.mark.parametrize("script", ALL)
def test_empty_window_writes_an_empty_file(tmp_path, script):
    done, rows = run(script, "2026-12-13T01:00:00Z", "2026-12-13T01:10:00Z", LOGS, tmp_path)
    assert done.returncode == 0, done.stderr
    assert rows == [] and done.stdout.split()[1] == "0"


def test_exports_never_print_alert_content(tmp_path):
    done, _ = run("export-alerts.py", "2026-12-13T00:00:00Z", "2026-12-14T00:05:00Z", LOGS, tmp_path)
    assert "full_log" not in done.stdout + done.stderr and "reflex-selftest" not in done.stdout + done.stderr
