"""AT-007 (unit): ``reflex reconcile`` over the real-format Wazuh host export fixtures (spec 12.6, 13.4, 13.9)
[REQ-OPS-008].

The exports are produced by running the real ``scripts/wazuh-host/export-alerts.py`` and
``export-n8n-delivered.py`` over ``tests/fixtures/wazuh_exports/logs`` (a window that spans the rotated
``ossec-alerts-13.json.gz`` day and the live ``alerts.json``), then the alerts are stored in Reflex
and the PRD AT-007 parser cases are built from them: the ``.json.gz`` day, an injected unknown ID, an
unmatched alert, and a line 6 s away (5 s still matches).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from reflex.constants import TENANT_ZERO_ID
from reflex.services.reconcile import parse_instant

pytestmark = [pytest.mark.at("AT-007"), pytest.mark.wp19]

ROOT = Path(__file__).resolve().parents[2]
LOGS = ROOT / "tests" / "fixtures" / "wazuh_exports" / "logs"
WINDOW = ("2026-12-13T00:00:00Z", "2026-12-14T00:05:00Z")
BINDINGS = {"REFLEX_INTAKE_KEY_BINDINGS": json.dumps(
    {"k1": {"tenant": "tenant0", "manager": "wazuh.manager"}})}


def _export(script: str, out: Path) -> Path:
    done = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "wazuh-host" / script),
                           "--from", WINDOW[0], "--to", WINDOW[1], "--logs-dir", str(LOGS),
                           "--out-dir", str(out)], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    path, count = done.stdout.split()
    assert int(count) > 0
    return Path(path)


@pytest.fixture
def exports(tmp_path):
    ids = _export("export-alerts.py", tmp_path / "out")
    n8n = _export("export-n8n-delivered.py", tmp_path / "out")
    return ids, n8n


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _write(path: Path, rows: list[dict]) -> Path:
    path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows),
                    encoding="utf-8")
    return path


def _store(cli, alert_ids, manager: str = "wazuh.manager") -> None:
    """Store tenant-zero alerts with these Wazuh IDs (as the intake would)."""
    with cli.db.connect("super") as conn:
        incident = conn.execute(
            "INSERT INTO reflex.incidents (tenant_id, group_key_type, srcip, first_seen, last_seen,"
            " alert_count, max_level) VALUES (%s, 'srcip', '9.9.9.1', now(), now(), 1, 10)"
            " RETURNING id", (TENANT_ZERO_ID,)).fetchone()[0]
        for wazuh_id in alert_ids:
            conn.execute(
                "INSERT INTO reflex.alerts (tenant_id, incident_id, manager_name, wazuh_alert_id,"
                " wazuh_timestamp, rule_id, rule_level, rule_description, agent_id, agent_name,"
                " srcip, raw, raw_sha256) VALUES (%s, %s, %s, %s, now(), '101470', 10,"
                " 'Reflex self-test', '013', 'reflex-test-01', '9.9.9.1', '{}'::jsonb, %s)",
                (TENANT_ZERO_ID, incident, manager, wazuh_id, hashlib.sha256(b"{}").digest()))


def _run(cli, ids: Path, n8n: Path, window=WINDOW, env=BINDINGS):
    return cli("reconcile", "--ids", str(ids), "--n8n-delivered", str(n8n), "--from", window[0],
               "--to", window[1], extra=env)


def test_clean_window_spanning_the_rotated_day(cli, exports):
    ids, n8n = exports
    alerts = _rows(ids)
    # The window reaches into the gzip-framed ossec-alerts-13.json.gz and the live alerts.json.
    days = {a["timestamp"][:10] for a in alerts}
    assert days == {"2026-12-13", "2026-12-14"}
    _store(cli, [a["id"] for a in alerts])
    before = cli.ledger_count()
    result = _run(cli, ids, n8n)
    assert result.code == 0, result.out + result.err
    assert result.json() == {"missing_in_reflex": [], "unmatched_n8n": [],
                             "counts": {"alerts": len(alerts), "n8n_200": len(_rows(n8n))},
                             "ok": True}
    assert cli.ledger_count() == before        # read-only


def test_injected_unknown_id_is_missing_in_reflex(cli, exports, tmp_path):
    ids, n8n = exports
    alerts = _rows(ids)
    _store(cli, [a["id"] for a in alerts])
    unknown = dict(alerts[0], id="1797299999.999999")
    n8n_rows = _rows(n8n) + [dict(_rows(n8n)[0])]   # its own n8n line, so only step 1 fails
    result = _run(cli, _write(tmp_path / "ids.jsonl", alerts + [unknown]),
                  _write(tmp_path / "n8n.jsonl", n8n_rows))
    assert result.code == 1
    body = result.json()
    assert body["missing_in_reflex"] == ["1797299999.999999"]
    assert body["unmatched_n8n"] == [] and body["ok"] is False


def test_unmatched_alert_without_its_n8n_line(cli, exports, tmp_path):
    ids, n8n = exports
    alerts = _rows(ids)
    _store(cli, [a["id"] for a in alerts])
    n8n_rows = _rows(n8n)
    dropped = n8n_rows.pop(0)                       # the first alert's delivery line
    assert dropped["rule_id"] == alerts[0]["rule_id"]
    result = _run(cli, ids, _write(tmp_path / "n8n.jsonl", n8n_rows))
    assert result.code == 1
    body = result.json()
    assert [u["id"] for u in body["unmatched_n8n"]] == [alerts[0]["id"]]
    assert body["counts"] == {"alerts": len(alerts), "n8n_200": len(n8n_rows)}
    assert body["ok"] is False


@pytest.mark.parametrize(("shift", "matched"), [(5, True), (6, False)], ids=["5s", "6s"])
def test_n8n_line_at_the_window_edge(cli, exports, tmp_path, shift, matched):
    ids, _n8n = exports
    alert = _rows(ids)[0]
    _store(cli, [alert["id"]])
    whole = alert["timestamp"][:19]                 # 2026-12-13T23:53:18 of ...:18.022+0000
    at = parse_instant(whole + "Z")
    line = {"rule_id": alert["rule_id"], "level": alert["level"],
            "ts": (at + dt.timedelta(seconds=shift)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    result = _run(cli, _write(tmp_path / "ids.jsonl", [alert]),
                  _write(tmp_path / "n8n.jsonl", [line]))
    # The alert carries milliseconds (.022), so "+5 s" on the whole second is 4.978 s away and
    # "+6 s" is 5.978 s away.
    assert (result.code == 0) is matched, result.out
    assert (result.json()["unmatched_n8n"] == []) is matched


def test_level_must_match_and_lines_are_used_once(cli, exports, tmp_path):
    ids, _n8n = exports
    a, b = _rows(ids)[:2]
    _store(cli, [a["id"], b["id"]])
    near = {"rule_id": a["rule_id"], "level": a["level"], "ts": a["timestamp"][:19] + "Z"}
    wrong_level = dict(near, level=a["level"] + 1)
    result = _run(cli, _write(tmp_path / "ids.jsonl", [a, dict(b, timestamp=a["timestamp"])]),
                  _write(tmp_path / "n8n.jsonl", [near, wrong_level]))
    body = result.json()
    assert result.code == 1
    assert [u["id"] for u in body["unmatched_n8n"]] == [b["id"]]


def test_alert_under_another_manager_or_with_no_binding_is_missing(cli, exports):
    ids, n8n = exports
    alerts = _rows(ids)
    _store(cli, [a["id"] for a in alerts], manager="other.manager")
    result = _run(cli, ids, n8n)
    assert result.code == 1
    assert result.json()["missing_in_reflex"] == [a["id"] for a in alerts]
    _store(cli, [a["id"] for a in alerts])
    assert _run(cli, ids, n8n).code == 0
    unbound = _run(cli, ids, n8n, env={"REFLEX_INTAKE_KEY_BINDINGS": "{}"})
    assert unbound.code == 1 and len(unbound.json()["missing_in_reflex"]) == len(alerts)


def test_residual_count(cli, exports, tmp_path):
    ids, n8n = exports
    alerts = _rows(ids)
    _store(cli, [a["id"] for a in alerts])
    # Two alerts at the same instant can share neither a line nor the count.
    twin = dict(alerts[-1], id="1797206420.999")
    _store(cli, [twin["id"]])
    result = _run(cli, _write(tmp_path / "ids.jsonl", alerts + [twin]), n8n)
    body = result.json()
    assert result.code == 1 and body["counts"]["n8n_200"] < body["counts"]["alerts"]


@pytest.mark.parametrize("content", [
    "not json\n",
    '{"id":"1","rule_id":"101470","level":10}\n',
    '{"id":"x1","rule_id":"101470","level":10,"timestamp":"2026-12-13T10:00:00.000+0000"}\n',
    '{"id":"1","rule_id":"101470","level":true,"timestamp":"2026-12-13T10:00:00.000+0000"}\n',
    '{"id":"1","rule_id":"101470","level":10,"timestamp":"2026-12-13 10:00"}\n',
], ids=["not-json", "missing-key", "bad-id", "bool-level", "bad-timestamp"])
def test_malformed_export_is_bad_input(cli, tmp_path, content):
    ids = tmp_path / "ids.jsonl"
    ids.write_text(content, encoding="utf-8")
    n8n = _write(tmp_path / "n8n.jsonl", [])
    result = _run(cli, ids, n8n)
    assert result.code == 65 and result.error()["error"] == "invalid_export"


def test_alert_outside_the_window_and_missing_file_are_bad_input(cli, exports, tmp_path):
    ids, n8n = exports
    result = _run(cli, ids, n8n, window=("2026-12-14T00:00:00Z", "2026-12-14T00:05:00Z"))
    assert result.code == 65
    missing = _run(cli, tmp_path / "absent.jsonl", n8n)
    assert missing.code == 65
    reversed_window = _run(cli, ids, n8n, window=(WINDOW[1], WINDOW[0]))
    assert reversed_window.code == 65
    assert cli("reconcile", "--ids", str(ids), "--n8n-delivered", str(n8n), "--from",
               "yesterday", "--to", WINDOW[1]).code == 64
