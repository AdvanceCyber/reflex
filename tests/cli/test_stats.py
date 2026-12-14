"""AT-066: each ``reflex stats --days N`` figure equals a direct count (spec 12.8, A-46)
[REQ-OPS-012].

The fixture spreads rows inside and outside a 7-day window: alerts, incidents
(with and without a source address), runs, approvals in every status,
decisions on every channel (``system`` included, which A-46 and W-A47-10
exclude), and ``proposal_skipped`` ledger entries. The expected values are
computed in Python from the raw rows, independently of the service's SQL
aggregates.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import secrets
import statistics

import pytest

from conftest import insert_run
from reflex.constants import PROPOSAL_SKIP_REASONS, TENANT_ZERO_ID
from reflex.ledger.append import append_events
from reflex.ledger.events import Event

pytestmark = pytest.mark.at("AT-066")

DAYS = 7


def _skip_event(reason: str) -> Event:
    return Event(event_type="proposal_skipped", tenant_id=TENANT_ZERO_ID, actor_type="machine",
                 actor_id="machine:intake",
                 subject={"incident_id": "7e1a0000-0000-4000-8000-0000000000c1",
                          "alert_id": "7e1a0000-0000-4000-8000-0000000000c2"},
                 payload={"reason": reason, "srcip": "203.0.113.1", "agent_id": "013",
                          "rule_id": "101470"})


def _approval(conn, run_id: str, status: str, created: dt.datetime,
              decided_after_s: float | None, channel: str | None) -> str:
    decided = None if decided_after_s is None else created + dt.timedelta(seconds=decided_after_s)
    return str(conn.execute(
        "INSERT INTO reflex.approvals (tenant_id, run_id, status, created_at, deadline,"
        " decided_at, decided_channel) VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id",
        (TENANT_ZERO_ID, run_id, status, created, created + dt.timedelta(seconds=900), decided,
         channel)).fetchone()[0])


def _decision(conn, approval_id: str, run_id: str, channel: str, outcome: str,
              decided_at: dt.datetime) -> None:
    decision = "none" if channel == "system" else "approve"
    reason = None if outcome == "accepted" else "revalidation:dispatch_disabled"
    conn.execute(
        "INSERT INTO reflex.decisions (tenant_id, approval_id, run_id, channel, decision,"
        " presented_identifier, outcome, reason, decided_at)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (TENANT_ZERO_ID, approval_id, run_id, channel, decision,
         "system:revalidation" if channel == "system" else "tg:1000000002", outcome, reason,
         decided_at))


@pytest.fixture
def populated(cli):
    with cli.db.connect("super") as conn:
        now = conn.execute("SELECT now()").fetchone()[0]
    inside = now - dt.timedelta(days=2)
    outside = now - dt.timedelta(days=DAYS + 3)
    with cli.db.connect("app") as conn:
        plan = [  # (state, created, approval status, decided after s, channel, decisions)
            ("proposed", inside, "pending", None, None, []),
            ("approved", inside, "approved", 40, "telegram", [("telegram", "accepted")]),
            ("denied", inside, "denied", 100, "reflex",
             [("reflex", "refused"), ("reflex", "accepted")]),
            ("denied", inside, "denied", 5, "system", [("system", "refused")]),
            ("expired", inside, "expired", 900, "system", []),
            ("expired", inside, "expired", 900, "system", []),
            ("approved", inside, "approved", 70, "reflex", [("reflex", "accepted")]),
            ("denied", outside, "denied", 30, "telegram", [("telegram", "accepted")]),
            ("expired", outside, "expired", 900, "system", []),
        ]
        for i, (state, created, status, after, channel, decisions) in enumerate(plan):
            run_id = insert_run(conn, state, srcip=f"203.0.113.{100 + i}")
            approval_id = _approval(conn, run_id, status, created, after, channel)
            for d_channel, outcome in decisions:
                _decision(conn, approval_id, run_id, d_channel, outcome,
                          created + dt.timedelta(seconds=after or 1))
        # Rule/agent incident (no srcip) with its alert, inside the window.
        incident = conn.execute(
            "INSERT INTO reflex.incidents (tenant_id, group_key_type, rule_agent_key,"
            " first_seen, last_seen, alert_count, max_level) VALUES (%s, 'rule_agent',"
            " '550|000', now(), now(), 1, 10) RETURNING id", (TENANT_ZERO_ID,)).fetchone()[0]
        conn.execute(
            "INSERT INTO reflex.alerts (tenant_id, incident_id, manager_name, wazuh_alert_id,"
            " wazuh_timestamp, rule_id, rule_level, rule_description, agent_id, agent_name,"
            " raw, raw_sha256) VALUES (%s, %s, 'wazuh.manager', %s, now(), '550', 10, 'fim',"
            " '000', 'manager', '{}'::jsonb, %s)",
            (TENANT_ZERO_ID, incident, secrets.token_hex(6), hashlib.sha256(b"{}").digest()))
        with conn.transaction():
            append_events(conn, [_skip_event(r) for r in
                                 ("cooldown", "cooldown", "allowlisted", "rate_limited")])
            append_events(conn, _skip_event("not_global"))
    with cli.db.connect("super") as conn:
        # Move the runs, incidents and alerts of the "outside" plan rows out of the window.
        conn.execute(
            "UPDATE reflex.runs SET created_at = a.created_at FROM reflex.approvals a"
            " WHERE a.run_id = runs.id")
        conn.execute(
            "UPDATE reflex.incidents i SET created_at = r.created_at FROM reflex.runs r"
            " WHERE r.incident_id = i.id")
        conn.execute(
            "UPDATE reflex.alerts al SET received_at = r.created_at FROM reflex.runs r"
            " WHERE r.trigger_alert_id = al.id")
        # One skip entry outside the window (triggers off: superuser fixture tamper only).
        conn.execute("SET session_replication_role = replica")
        conn.execute("UPDATE reflex.ledger SET occurred_at = occurred_at - interval '30 days'"
                     " WHERE seq = (SELECT max(seq) FROM reflex.ledger)")
    return cli


def _expected(cli) -> dict:
    (now,) = cli.query("SELECT now()")[0]
    since = now - dt.timedelta(days=DAYS)

    def within(ts):
        return ts is not None and ts >= since

    alerts = [r for (r,) in cli.query("SELECT received_at FROM reflex.alerts")]
    incidents = cli.query("SELECT created_at, srcip FROM reflex.incidents")
    runs = [r for (r,) in cli.query("SELECT created_at FROM reflex.runs")]
    skips = cli.query("SELECT occurred_at, payload->>'reason' FROM reflex.ledger"
                      " WHERE event_type = 'proposal_skipped'")
    decisions = cli.query("SELECT decided_at, channel, outcome FROM reflex.decisions")
    approvals = cli.query("SELECT created_at, status, decided_at, decided_channel"
                          " FROM reflex.approvals")
    window_approvals = [a for a in approvals if within(a[0])]
    closed = [a for a in window_approvals if a[1] != "pending"]
    expired = [a for a in closed if a[1] == "expired"]
    durations = [(a[2] - a[0]).total_seconds() for a in window_approvals
                 if a[1] in ("approved", "denied") and a[3] != "system"]
    skip_counts = dict.fromkeys(PROPOSAL_SKIP_REASONS, 0)
    for ts, reason in skips:
        if within(ts):
            skip_counts[reason] += 1
    outcomes = {"accepted": 0, "refused": 0}
    for ts, channel, outcome in decisions:
        if within(ts) and channel != "system":
            outcomes[outcome] += 1
    return {
        "alerts": sum(1 for ts in alerts if within(ts)),
        "incidents": sum(1 for ts, _ in incidents if within(ts)),
        "incidents_with_srcip": sum(1 for ts, ip in incidents if within(ts) and ip is not None),
        "proposals": sum(1 for ts in runs if within(ts)),
        "skips_by_reason": skip_counts,
        "decisions_by_outcome": outcomes,
        "expired_ratio": round(len(expired) / len(closed), 4) if closed else None,
        "median_time_to_decision_s": round(statistics.median(durations), 3)
        if durations else None,
    }


def test_each_figure_equals_a_direct_count(populated):
    result = populated("stats", "--days", str(DAYS))
    assert result.code == 0, result.err
    body = result.json()
    expected = _expected(populated)
    for key, value in expected.items():
        assert body[key] == value, key
    # The fixture exercises every branch with non-trivial numbers.
    assert body["alerts"] == 8 and body["proposals"] == 7
    assert body["incidents"] == 8 and body["incidents_with_srcip"] == 7
    assert body["skips_by_reason"]["cooldown"] == 2
    assert body["skips_by_reason"]["not_global"] == 0  # its entry lies outside the window
    assert body["decisions_by_outcome"] == {"accepted": 3, "refused": 1}
    assert body["expired_ratio"] == round(2 / 6, 4)
    assert body["median_time_to_decision_s"] == 70.0
    assert body["days"] == DAYS and body["since"] < body["generated_at"]


def test_system_rows_are_excluded_from_decision_statistics(populated):
    """W-A47-10: a tick denial (``channel 'system'``) is not a decision attempt."""
    body = populated("stats", "--days", str(DAYS)).json()
    (system_rows,) = populated.query(
        "SELECT count(*) FROM reflex.decisions WHERE channel = 'system'")[0]
    assert system_rows == 1
    total = sum(body["decisions_by_outcome"].values())
    (all_rows,) = populated.query(
        "SELECT count(*) FROM reflex.decisions WHERE decided_at >= now() - interval '7 days'")[0]
    assert total == all_rows - system_rows


def test_wider_window_includes_older_rows(populated):
    body = populated("stats", "--days", "30").json()
    assert body["alerts"] == 10 and body["proposals"] == 9
    assert body["skips_by_reason"]["not_global"] == 0  # 30 days ago exactly: still outside
    body = populated("stats", "--days", "31").json()
    assert body["skips_by_reason"]["not_global"] == 1


def test_days_validation(cli):
    for bad in ("0", "-1", "abc", "3651"):
        result = cli("stats", "--days", bad)
        assert result.code == 64, bad
    result = cli("stats", "--days", "1")
    assert result.code == 0
    body = result.json()
    assert body["alerts"] == 0 and body["expired_ratio"] is None
    assert body["median_time_to_decision_s"] is None
