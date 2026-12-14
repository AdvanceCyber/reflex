"""AT-072 (unit): ``reflex reconcile-actions`` (spec 12.6, A-55) [REQ-CISO-006].

The agent-side inputs start from the real-format captures in ``tests/fixtures/wazuh_exports``: the
``iptables -S`` / ``ip6tables -S`` listing and the ``active-responses.log`` written by the production
``reflex-fw`` inside a ``reflex-test-agent`` built from ``deploy/test-agent/Dockerfile`` (WP-19 local
4.14.11 run), with run IDs and addresses rewritten to the runs each case stores. Covered: a clean
cycle; the three cases (``orphan``, ``mismatch``, ``wrong_state``); the AT-072 hand-inserted
``exp=0`` rule; and the three A-55 drill cases (a 403 for the test agent inside a drill window is
``drill_denied``, the same call outside it is an orphan, a 403 for agent 008 inside it is an orphan).
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from pathlib import Path

import pytest

from conftest import TEST_AGENT_ID, insert_run
from reflex.constants import TENANT_ZERO_ID
from reflex.ledger.append import append_events
from reflex.ledger.events import Event

pytestmark = [pytest.mark.at("AT-072"), pytest.mark.wp19]

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "wazuh_exports"
CAPTURED_RUN = "6a4c2a1e-1b2c-4d3e-8f40-5a6b7c8d9e0f"     # the run ID in the captured rules
CAPTURED_V4, CAPTURED_V6 = "8.8.4.4", "2606:4700:4700::1001"


def _claim(cli, run_id: str, purpose: str) -> dt.datetime:
    """Append one nonce_claimed for the run; return its occurred_at."""
    with cli.db.connect("app") as conn, conn.transaction():
        append_events(conn, Event(
            event_type="nonce_claimed", tenant_id=TENANT_ZERO_ID, actor_type="machine",
            actor_id="engine:k1", subject={"run_id": run_id},
            payload={"nonce_id": str(uuid.uuid4()), "purpose": purpose,
                     "claimed_at": dt.datetime.now(dt.UTC)}))
    return cli.query("SELECT occurred_at FROM reflex.ledger WHERE event_type = 'nonce_claimed'"
                     " AND subject->>'run_id' = %s ORDER BY seq DESC LIMIT 1", (run_id,))[0][0]


def _run(cli, state: str, srcip: str, **overrides) -> str:
    with cli.db.connect("app") as conn:
        return insert_run(conn, state, srcip=srcip, **overrides)


def _rules(run_id: str, v4: str | None = None, v6: str | None = None) -> str:
    text = (FIXTURES / "agent-rules.txt").read_text(encoding="utf-8").replace(CAPTURED_RUN, run_id)
    lines = []
    for line in text.splitlines():
        if CAPTURED_V4 in line:
            if v4 is None:
                continue
            line = line.replace(CAPTURED_V4, v4)
        if CAPTURED_V6 in line:
            if v6 is None:
                continue
            line = line.replace(CAPTURED_V6, v6)
        lines.append(line)
    return "\n".join(lines) + "\n"


def _ar(run_id: str, ip: str, modes=("add",)) -> str:
    """The captured header line plus one reflex-fw line per mode, in the captured format."""
    header = (FIXTURES / "agent-active-responses.log").read_text(encoding="utf-8").splitlines()[0]
    out = [header]
    for mode in modes:
        exp = "1797300000" if mode == "add" else "0"
        result = "inserted" if mode == "add" else "removed n=1"
        out.append(f"2026-12-14T00:00:58Z reflex-fw: {mode} run={run_id} ip={ip} exp={exp}"
                   f" result={result}")
    return "\n".join(out) + "\n"


def _api(rows) -> str:
    return "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows)


def _call(at: dt.datetime, agent: str, status: int = 200) -> dict:
    return {"ts": at.strftime("%Y-%m-%dT%H:%M:%SZ"), "user": "reflex-n8n", "method": "PUT",
            "path": "/active-response", "status": status, "agents_list": agent}


def _dir(tmp_path: Path, *, rules: str = "", ar: str = "", api: str = "",
         drills: str | None = None) -> Path:
    d = tmp_path / f"reconcile-{uuid.uuid4().hex[:8]}"
    d.mkdir()
    (d / "rules.txt").write_text(rules, encoding="utf-8")
    (d / "ar.log").write_text(ar, encoding="utf-8")
    (d / "api.jsonl").write_text(api, encoding="utf-8")
    if drills is not None:
        (d / "drills.jsonl").write_text(drills, encoding="utf-8")
    return d


def _reconcile(cli, d: Path):
    return cli("reconcile-actions", "--dir", str(d))


def _cases(result) -> list[tuple[str, str, str | None]]:
    return [(c["case"], c["source"], c["run_id"]) for c in result.json().get("cases", [])]


def test_clean_act_and_rollback_cycle(cli, tmp_path):
    run = _run(cli, "active", "8.8.4.4")
    act_at = _claim(cli, run, "act")
    rb_at = _claim(cli, run, "rollback")
    d = _dir(tmp_path, rules=_rules(run, v4="8.8.4.4"),
             ar=_ar(run, "8.8.4.4", modes=("add", "unblock")),
             api=_api([_call(act_at + dt.timedelta(seconds=1), TEST_AGENT_ID),
                       _call(rb_at + dt.timedelta(seconds=1), TEST_AGENT_ID)]))
    before = cli.ledger_count()
    result = _reconcile(cli, d)
    assert result.code == 0, result.out + result.err
    assert result.json() == {"ok": True, "rules": 1, "ar_lines": 2, "api_calls": 2,
                             "drill_denied": 0}
    assert cli.ledger_count() == before          # read-only


def test_ipv6_rule_and_unquoted_comment_form(cli, tmp_path):
    run = _run(cli, "active", "2606:4700:4700::1001", srcip_key="2606:4700:4700::/64")
    _claim(cli, run, "act")
    rules = _rules(run, v6="2606:4700:4700::1001").replace('"', "")
    result = _reconcile(cli, _dir(tmp_path, rules=rules))
    assert result.code == 0, result.out
    assert result.json()["rules"] == 1


def test_rule_and_log_line_of_an_unknown_run_are_orphans(cli, tmp_path):
    ghost = str(uuid.uuid4())
    result = _reconcile(cli, _dir(tmp_path, rules=_rules(ghost, v4="8.8.4.4"),
                                  ar=_ar(ghost, "8.8.4.4")))
    assert result.code == 1
    assert _cases(result) == [("orphan", "rule", ghost), ("orphan", "ar_log", ghost)]


def test_at072_hand_inserted_exp0_rule_is_named_as_orphan(cli, tmp_path):
    run = _run(cli, "active", "8.8.4.4")
    _claim(cli, run, "act")
    clean = _rules(run, v4="8.8.4.4")
    assert _reconcile(cli, _dir(tmp_path, rules=clean)).code == 0
    hand = str(uuid.uuid4())
    manual = (f'-A REFLEX-DROP -s 9.9.9.10/32 -m comment --comment "reflex:{hand}:exp=0"'
              " -j DROP\n")
    result = _reconcile(cli, _dir(tmp_path, rules=clean + manual))
    assert result.code == 1
    assert _cases(result) == [("orphan", "rule", hand)]
    assert hand in result.out
    assert _reconcile(cli, _dir(tmp_path, rules=clean)).code == 0     # removed: clean again


def test_unblock_needs_a_rollback_claim(cli, tmp_path):
    run = _run(cli, "rolled_back", "8.8.4.4")
    _claim(cli, run, "act")
    result = _reconcile(cli, _dir(tmp_path, ar=_ar(run, "8.8.4.4", modes=("add", "unblock"))))
    assert result.code == 1
    assert _cases(result) == [("orphan", "ar_log", run)]
    assert "nonce_claimed(rollback)" in result.out


def test_srcip_or_agent_differing_from_the_snapshot_is_a_mismatch(cli, tmp_path):
    run = _run(cli, "active", "8.8.4.4")
    _claim(cli, run, "act")
    result = _reconcile(cli, _dir(tmp_path, rules=_rules(run, v4="8.8.8.8"),
                                  ar=_ar(run, "8.8.8.8")))
    assert result.code == 1
    assert _cases(result) == [("mismatch", "rule", run), ("mismatch", "ar_log", run)]
    other = _run(cli, "active", "9.9.9.9", agent_id="014",
                 action=json.dumps({"srcip": "9.9.9.9", "agent_id": "014"}))
    _claim(cli, other, "act")
    result = _reconcile(cli, _dir(tmp_path, rules=_rules(other, v4="9.9.9.9")))
    assert _cases(result) == [("mismatch", "rule", other)]


@pytest.mark.parametrize("state", ["proposed", "approved", "denied", "expired", "dispatch_blocked",
                                   "dispatch_failed", "rolled_back"])
def test_live_rule_in_a_wrong_state(cli, tmp_path, state):
    run = _run(cli, state, "8.8.4.4")
    _claim(cli, run, "act")
    result = _reconcile(cli, _dir(tmp_path, rules=_rules(run, v4="8.8.4.4")))
    assert result.code == 1
    assert _cases(result) == [("wrong_state", "rule", run)]


@pytest.mark.parametrize("state", ["dispatched", "active", "callback_timeout", "failed",
                                   "rollback_pending", "rollback_dispatched", "rollback_failed"])
def test_live_rule_in_an_allowed_state(cli, tmp_path, state):
    run = _run(cli, state, "8.8.4.4")
    _claim(cli, run, "act")
    assert _reconcile(cli, _dir(tmp_path, rules=_rules(run, v4="8.8.4.4"))).code == 0


def test_dispatched_rule_without_an_accepted_act_claim_is_an_orphan(cli, tmp_path):
    run = _run(cli, "dispatched", "8.8.4.4")
    result = _reconcile(cli, _dir(tmp_path, rules=_rules(run, v4="8.8.4.4")))
    assert _cases(result) == [("orphan", "rule", run)]


def test_rule_without_a_reflex_comment_and_unrunnable_log_lines(cli, tmp_path):
    rules = "-N REFLEX-DROP\n-A REFLEX-DROP -s 9.9.9.11/32 -j DROP\n-A INPUT -j REFLEX-DROP\n"
    ar = ("2026-12-14T00:00:01Z reflex-fw: - run=- ip=- exp=- result=refused: bad_input\n"
          "2026-12-14T00:00:02Z reflex-fw: garbled\n"
          "2026-12-14T00:00:03Z reflex-fw: sweep run=6a4c2a1e-1b2c-4d3e-8f40-5a6b7c8d9e0f"
          " ip=8.8.4.4 exp=1 result=removed\n")
    result = _reconcile(cli, _dir(tmp_path, rules=rules, ar=ar))
    assert result.code == 1
    assert sorted(c for c, _s, _r in _cases(result)) == ["orphan", "orphan", "orphan"]
    assert result.json()["ar_lines"] == 3


def test_api_call_with_no_claim_or_for_another_agent(cli, tmp_path):
    run = _run(cli, "active", "8.8.4.4")
    at = _claim(cli, run, "act")
    d = _dir(tmp_path, api=_api([_call(at + dt.timedelta(seconds=2), TEST_AGENT_ID),
                                 _call(at + dt.timedelta(seconds=3), TEST_AGENT_ID)]))
    result = _reconcile(cli, d)                  # one claim explains one call only
    assert _cases(result) == [("orphan", "api", None)]
    d = _dir(tmp_path, api=_api([_call(at + dt.timedelta(seconds=2), "008")]))
    assert _cases(_reconcile(cli, d)) == [("mismatch", "api", None)]
    d = _dir(tmp_path, api=_api([_call(at + dt.timedelta(seconds=400), TEST_AGENT_ID)]))
    assert _cases(_reconcile(cli, d)) == [("orphan", "api", None)]


def _drill_dir(tmp_path, call_at, agent, start, end):
    drill = json.dumps({"from": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "to": end.strftime("%Y-%m-%dT%H:%M:%SZ"), "agent_id": TEST_AGENT_ID,
                        "evidence": "AT-086-drill-20261214T000000Z"}) + "\n"
    return _dir(tmp_path, api=_api([_call(call_at, agent, 403)]), drills=drill)


def test_a55_drill_403_for_the_test_agent_inside_the_window_is_drill_denied(cli, tmp_path):
    start = dt.datetime(2026, 12, 14, 0, 0, tzinfo=dt.UTC)
    end = start + dt.timedelta(minutes=10)
    result = _reconcile(cli, _drill_dir(tmp_path, start + dt.timedelta(minutes=5), TEST_AGENT_ID,
                                        start, end))
    assert result.code == 0, result.out
    assert result.json() == {"ok": True, "rules": 0, "ar_lines": 0, "api_calls": 1,
                             "drill_denied": 1}


def test_a55_same_call_outside_the_drill_window_is_an_orphan(cli, tmp_path):
    start = dt.datetime(2026, 12, 14, 0, 0, tzinfo=dt.UTC)
    end = start + dt.timedelta(minutes=10)
    result = _reconcile(cli, _drill_dir(tmp_path, end + dt.timedelta(seconds=1), TEST_AGENT_ID,
                                        start, end))
    assert result.code == 1
    assert _cases(result) == [("orphan", "api", None)]


def test_a55_403_for_agent_008_inside_the_window_is_an_orphan(cli, tmp_path):
    start = dt.datetime(2026, 12, 14, 0, 0, tzinfo=dt.UTC)
    end = start + dt.timedelta(minutes=10)
    result = _reconcile(cli, _drill_dir(tmp_path, start + dt.timedelta(minutes=5), "008",
                                        start, end))
    assert result.code == 1
    assert _cases(result) == [("orphan", "api", None)]


def test_a55_a_2xx_call_inside_a_drill_window_is_still_an_orphan(cli, tmp_path):
    start = dt.datetime(2026, 12, 14, 0, 0, tzinfo=dt.UTC)
    d = _drill_dir(tmp_path, start + dt.timedelta(minutes=5), TEST_AGENT_ID, start,
                   start + dt.timedelta(minutes=10))
    rows = [json.loads(line) for line in (d / "api.jsonl").read_text().splitlines()]
    rows[0]["status"] = 200
    (d / "api.jsonl").write_text(_api(rows), encoding="utf-8")
    assert _cases(_reconcile(cli, d)) == [("orphan", "api", None)]


def test_captured_real_api_export_parses(cli, tmp_path):
    """The api.jsonl the export script writes from the captured 4.14.11 api.log is accepted."""
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[2]
    done = subprocess.run([sys.executable, "-I", str(root / "scripts/wazuh-host/export-api-log.py"),
                           "--from", "2026-12-13T00:00:00Z", "--to", "2026-12-14T00:05:00Z",
                           "--logs-dir", str(FIXTURES / "logs"), "--out-dir", str(tmp_path / "o")],
                          capture_output=True, text=True, check=True)
    path, count = done.stdout.split()
    d = _dir(tmp_path, api=Path(path).read_text(encoding="utf-8"))
    result = _reconcile(cli, d)
    # No claims exist in this database, so every captured call is an orphan; none is dropped.
    assert result.code == 1
    assert result.json()["api_calls"] == int(count) > 0
    assert {c for c, _s, _r in _cases(result)} == {"orphan"}


@pytest.mark.parametrize(("name", "content"), [
    ("api.jsonl", "not json\n"),
    ("api.jsonl", '{"ts":"2026-12-14T00:00:00Z","user":"wazuh","method":"PUT",'
                  '"path":"/active-response","status":200,"agents_list":"013"}\n'),
    ("api.jsonl", '{"ts":"x","user":"reflex-n8n","method":"PUT","path":"/active-response",'
                  '"status":200,"agents_list":"013"}\n'),
    ("drills.jsonl", '{"from":"2026-12-14T00:10:00Z","to":"2026-12-14T00:00:00Z",'
                     '"agent_id":"013","evidence":"x"}\n'),
], ids=["not-json", "other-user", "bad-ts", "reversed-drill"])
def test_malformed_inputs_are_bad_input(cli, tmp_path, name, content):
    d = _dir(tmp_path)
    (d / name).write_text(content, encoding="utf-8")
    result = _reconcile(cli, d)
    assert result.code == 65 and result.error()["error"] == "invalid_input"


def test_missing_input_file_is_bad_input(cli, tmp_path):
    d = _dir(tmp_path)
    (d / "ar.log").unlink()
    assert _reconcile(cli, d).code == 65
