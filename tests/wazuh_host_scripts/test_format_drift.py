"""Format drift: every Wazuh host export script over every real-format fixture (spec 12.6, 13.9, QA G-16)
[REQ-OPS-008, REQ-CISO-006, REQ-CISO-022].

Each script must account for every line of every fixture file it reads: the exported count equals an
independent count taken here from the raw fixture lines, and one line of any fixture altered to an
unknown shape makes the script exit 1 instead of skipping it. A Wazuh upgrade that changes a log
format therefore fails here, before it can make ``reflex reconcile`` or ``reconcile-actions`` pass on
silently missing lines.
"""

from __future__ import annotations

import gzip
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [pytest.mark.at("AT-007"), pytest.mark.wp19]

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "wazuh_exports"
LOGS = FIXTURES / "logs"
SCRIPTS = ROOT / "scripts" / "wazuh-host"
WINDOW = ("2026-12-13T00:00:00Z", "2026-12-14T00:05:00Z")
ALERT_FILES = [LOGS / "alerts" / "alerts.json", LOGS / "alerts" / "2026" / "Dec" / "ossec-alerts-13.json.gz"]
API_FILES = [LOGS / "api.log", LOGS / "api" / "2026" / "Dec" / "api.log-13.gz"]


def _lines(path: Path) -> list[str]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as fh:
        return [line.rstrip("\n") for line in fh if line.strip()]


def export(script: str, logs: Path, out: Path, *extra: str) -> tuple[int, list[str], str]:
    done = subprocess.run([sys.executable, "-I", str(SCRIPTS / script), "--from", WINDOW[0], "--to",
                           WINDOW[1], "--logs-dir", str(logs), "--out-dir", str(out), *extra],
                          capture_output=True, text=True, timeout=60)
    if done.returncode != 0:
        return done.returncode, [], done.stderr
    path, count = done.stdout.split()
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    assert int(count) == len(lines)
    return 0, lines, done.stderr


def test_every_fixture_file_exists_and_is_not_empty():
    for path in [*ALERT_FILES, *API_FILES, LOGS / "integrations.log",
                 FIXTURES / "agent-active-responses.log", FIXTURES / "agent-rules.txt"]:
        assert _lines(path), path


def test_alerts_export_accounts_for_every_alert_line(tmp_path):
    raw = [json.loads(line) for path in ALERT_FILES for line in _lines(path)]
    high = sorted((a["id"], a["rule"]["id"], a["rule"]["level"]) for a in raw if a["rule"]["level"] >= 10)
    anchors = [a["full_log"] for a in raw if a["rule"]["id"] == "101471"]
    rc, lines, err = export("export-alerts.py", LOGS, tmp_path)
    assert rc == 0, err
    got = sorted((r["id"], r["rule_id"], r["level"]) for r in map(json.loads, lines))
    assert got == high and len(got) > 0
    for row in map(json.loads, lines):
        assert set(row) == {"id", "rule_id", "level", "timestamp"}
    rc, lines, err = export("export-alerts.py", LOGS, tmp_path, "--anchors")
    assert rc == 0, err
    assert sorted(lines) == sorted(anchors) and len(lines) >= 2
    assert all(re.match(r"^reflex-anchor seq=\d+ hash=[0-9a-f]{64} at=\S+$", line) for line in lines)


def test_n8n_export_accounts_for_every_custom_n8n_200_line(tmp_path):
    raw = _lines(LOGS / "integrations.log")
    want = [line for line in raw if " custom-n8n: " in line and line.endswith("sent to n8n: 200")]
    assert len(want) < len([line for line in raw if " custom-n8n: " in line]), "fixture keeps a non-200 line"
    rc, lines, err = export("export-n8n-delivered.py", LOGS, tmp_path)
    assert rc == 0, err
    assert len(lines) == len(want) > 0
    for row, line in zip(map(json.loads, lines), want, strict=True):
        m = re.search(r"Alert (\d+) \(level (\d+)\)", line)
        assert (row["rule_id"], row["level"]) == (m.group(1), int(m.group(2)))
        assert row["ts"] == line[:19].replace("/", "-").replace(" ", "T") + "Z"


def test_api_export_accounts_for_every_reflex_n8n_put(tmp_path):
    raw = [line for path in API_FILES for line in _lines(path)]
    want = [line for line in raw if " reflex-n8n " in line and '"PUT /active-response"' in line]
    assert any(" reflex-n8n " in line and "authenticate" in line for line in raw), "fixture keeps an auth line"
    rc, lines, err = export("export-api-log.py", LOGS, tmp_path)
    assert rc == 0, err
    rows = list(map(json.loads, lines))
    assert len(rows) == len(want) > 0
    for row in rows:
        assert set(row) == {"ts", "user", "method", "path", "status", "agents_list"}
        assert (row["user"], row["method"], row["path"]) == ("reflex-n8n", "PUT", "/active-response")
    assert sorted(r["status"] for r in rows) == sorted(int(line.rsplit(": ", 1)[1]) for line in want)


def _copy_logs(tmp_path: Path) -> Path:
    dst = tmp_path / "logs"
    shutil.copytree(LOGS, dst)
    return dst


def _rewrite(path: Path, fn) -> None:
    lines = _lines(path)
    lines = fn(lines)
    data = "\n".join(lines) + "\n"
    if path.suffix == ".gz":
        with gzip.open(path, "wt", encoding="utf-8") as fh:
            fh.write(data)
    else:
        path.write_text(data, encoding="utf-8")


@pytest.mark.parametrize("rel", ["alerts/alerts.json", "alerts/2026/Dec/ossec-alerts-13.json.gz"])
@pytest.mark.parametrize("anchors", [False, True])
def test_alerts_export_rejects_one_drifted_line(tmp_path, rel, anchors):
    logs = _copy_logs(tmp_path)
    _rewrite(logs / rel, lambda ls: ls[:1] + [ls[1].replace('"timestamp":"', '"timestamp":"T')] + ls[2:])
    rc, _, err = export("export-alerts.py", logs, tmp_path / "out", *(["--anchors"] if anchors else []))
    assert rc == 1, err


@pytest.mark.parametrize("rel", ["alerts/alerts.json", "alerts/2026/Dec/ossec-alerts-13.json.gz"])
def test_alerts_export_rejects_a_truncated_line(tmp_path, rel):
    logs = _copy_logs(tmp_path)
    _rewrite(logs / rel, lambda ls: ls[:-1] + [ls[-1][: len(ls[-1]) // 2]])
    rc, _, err = export("export-alerts.py", logs, tmp_path / "out")
    assert rc == 1, err


def test_n8n_export_rejects_a_drifted_custom_n8n_line(tmp_path):
    logs = _copy_logs(tmp_path)
    _rewrite(logs / "integrations.log",
             lambda ls: [line.replace("sent to n8n: 200", "delivered to n8n (200)", 1)
                         if "custom-n8n: Alert" in line else line for line in ls])
    rc, _, err = export("export-n8n-delivered.py", logs, tmp_path / "out")
    assert rc == 1, err


def test_n8n_export_rejects_a_drifted_timestamp(tmp_path):
    logs = _copy_logs(tmp_path)
    _rewrite(logs / "integrations.log",
             lambda ls: ["Dec 13 23:57:29 " + line[20:] if "custom-n8n" in line else line for line in ls])
    rc, _, err = export("export-n8n-delivered.py", logs, tmp_path / "out")
    assert rc == 1, err


@pytest.mark.parametrize("rel", ["api.log", "api/2026/Dec/api.log-13.gz"])
def test_api_export_rejects_a_drifted_reflex_n8n_line(tmp_path, rel):
    logs = _copy_logs(tmp_path)

    def drift(lines: list[str]) -> list[str]:
        i = next(i for i, line in enumerate(lines) if " reflex-n8n " in line)
        return lines[:i] + [lines[i].replace(" with parameters ", " params ")] + lines[i + 1:]

    _rewrite(logs / rel, drift)
    rc, _, err = export("export-api-log.py", logs, tmp_path / "out")
    assert rc == 1, err


def test_other_integrations_and_users_are_ignored_not_errors(tmp_path):
    """Lines of other integrations (maltiverse, custom-reflex) and other API users stay out silently."""
    raw = _lines(LOGS / "integrations.log")
    assert any("maltiverse" in line for line in raw) and any("custom-reflex" in line for line in raw)
    api = [line for path in API_FILES for line in _lines(path)]
    assert any(" wazuh " in line for line in api)
    for script in ("export-n8n-delivered.py", "export-api-log.py"):
        rc, _, err = export(script, LOGS, tmp_path / script)
        assert rc == 0, err
