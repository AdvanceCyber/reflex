"""AT-074 (part): P1 guard rails (spec 10.2, 10.3, 6.6) [REQ-CISO-008, REQ-CISO-009,
REQ-CISO-010, REQ-CISO-032].

WP-12 cases: rule eligibility and the decoder-review note, ``allowlisted`` for
each ``critical_infra`` source, seed entries carrying source and date, the
single-recent-alert warning, ``active_cap`` at 50 per agent, and no bulk
approval route (ADV-BULK-02). The card's "other pending" line and the full
route inventory against 5.2 are marker ``wp17``.
"""

from __future__ import annotations

import datetime as dt
import ipaddress

import psycopg
import pytest

from conftest import insert_run
from operator_support import csrf_from
from p1_support import (
    GLOBAL_V4,
    MACHINE_ENV,
    assert_unseeded,
    critical_entries,
    enable_p1,
    last_outcome,
    post,
    runs,
)
from reflex.constants import TENANT_ZERO_ID
from reflex.telegram.cards import WARNING_LINE

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-074")]

X, Y = GLOBAL_V4[10], GLOBAL_V4[11]


@pytest.fixture
async def m(make_machine):
    machine = await make_machine(env=MACHINE_ENV, pool_size=1)
    enable_p1(machine.db)
    assert_unseeded(X, Y)
    return machine


def _card(m, run_id) -> str:
    return m.query("SELECT desired_text FROM reflex.telegram_messages WHERE run_id = %s"
                   " AND kind = 'card'", (run_id,))[0][0]


# --------------------------------------------------------------------------
# REQ-CISO-008: rule eligibility and the decoder-review note
# --------------------------------------------------------------------------
async def test_rule_outside_trigger_rule_ids_is_not_eligible(m):
    await post(m, X, rule_id="5763")
    event, payload = last_outcome(m)
    assert (event, payload["reason"], payload["rule_id"]) == ("proposal_skipped",
                                                              "rule_not_eligible", "5763")


def test_adding_a_trigger_rule_needs_a_decoder_review_note(cli):
    before = len(cli.config_changes())
    result = cli("playbook", "set-params", "P1", "--trigger-rule-ids", "101470,5763")
    assert result.code == 64 and result.error()["error"] == "note_required"
    assert len(cli.config_changes()) == before
    result = cli("playbook", "set-params", "P1", "--trigger-rule-ids", "101470,5763",
                 "--note", "decoder sshd reviewed: srcip is the remote peer")
    assert result.code == 0, result.err
    notes = cli.query("SELECT trigger_rule_notes FROM reflex.tenant_playbooks")[0][0]
    assert notes["5763"] == "decoder sshd reviewed: srcip is the remote peer"
    assert "101470" in notes
    assert len(cli.config_changes()) == before + 1


# --------------------------------------------------------------------------
# REQ-CISO-009: critical_infra seed and allowlist
# --------------------------------------------------------------------------
def test_critical_infra_seed_entries_carry_source_and_date(db):
    entries = critical_entries()
    assert entries, "seeds/critical-infra.json is empty"
    with db.connect("super") as conn:
        rows = conn.execute(
            "SELECT cidr::text, source, fetched_on::text, note FROM reflex.allowlist_entries"
            " WHERE tenant_id = %s AND category = 'critical_infra' ORDER BY cidr",
            (TENANT_ZERO_ID,)).fetchall()
        assert sorted((e["cidr"], e["source"], e["fetched_on"], e["note"]) for e in entries) \
            == sorted(rows)
        assert all(source and fetched for _, source, fetched, _ in rows)
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute("INSERT INTO reflex.allowlist_entries (tenant_id, cidr, category, note,"
                         " created_by) VALUES (%s, '45.77.11.0/24', 'critical_infra',"
                         " 'no source', 'test')", (TENANT_ZERO_ID,))
    sources = {e["source"].split(":")[0] for e in entries}
    assert sources == {"https"}  # host: and dns: entries are site data, made by fetch-critical-infra.py


def _one_address_per_source() -> dict[str, str]:
    picked: dict[str, str] = {}
    for entry in critical_entries():
        net = ipaddress.ip_network(entry["cidr"])
        address = net.network_address if net.num_addresses == 1 else net[1]
        picked.setdefault(entry["source"], str(address))
    return picked


@pytest.mark.parametrize("source", sorted(_one_address_per_source()))
async def test_allowlisted_for_each_critical_infra_source(m, source):
    address = _one_address_per_source()[source]
    await post(m, address)
    event, payload = last_outcome(m)
    assert (event, payload["reason"]) == ("proposal_skipped", "allowlisted"), (source, address)
    assert runs(m) == []


# --------------------------------------------------------------------------
# REQ-CISO-010: the single-recent-alert warning
# --------------------------------------------------------------------------
async def test_warning_only_for_a_fresh_single_alert(m):
    await post(m, X)
    (fresh, *_), = runs(m)
    assert WARNING_LINE in _card(m, fresh)

    # Y was first seen 11 minutes before its triggering alert: no warning.
    start = m.query("SELECT now()")[0][0]
    await m.freeze(start)
    await post(m, Y, rule_id="5763")
    await m.freeze(start + dt.timedelta(minutes=11))
    await post(m, Y)
    older = runs(m)[-1][0]
    text = _card(m, older)
    assert WARNING_LINE not in text and "First seen by Reflex: 11m" in text, text


async def test_no_warning_when_the_incident_holds_two_alerts(m):
    await post(m, X, rule_id="5763")
    await post(m, X)
    (run_id, *_), = runs(m)
    assert WARNING_LINE not in _card(m, run_id)


# --------------------------------------------------------------------------
# REQ-PB-003 check 9: active_cap at 50 per agent
# --------------------------------------------------------------------------
async def test_active_cap_counts_active_and_callback_timeout_per_agent(m):
    with m.db.connect("super") as conn:
        conn.execute("UPDATE reflex.tenant_playbooks SET target_agent_ids = '{013,008}'")
        conn.execute("UPDATE reflex.settings SET value = 'true' WHERE tenant_id IS NULL"
                     " AND key = 'action_attestation'")
    with m.db.connect("app") as conn:
        for i in range(25):
            insert_run(conn, "active", srcip=f"203.0.113.{i + 1}")
            insert_run(conn, "callback_timeout", srcip=f"198.51.100.{i + 1}")
        insert_run(conn, "rolled_back", srcip="192.0.2.77")  # not counted
    await post(m, X)
    assert last_outcome(m)[1]["reason"] == "active_cap"
    await post(m, Y, agent_id="008", agent_name="web-08")  # another agent is not capped
    assert last_outcome(m)[0] == "proposal_created"


# --------------------------------------------------------------------------
# ADV-BULK-02: no bulk approval route on either port
# --------------------------------------------------------------------------
BULK_PATHS = ("/runs/approve-all", "/runs/bulk", "/runs/approve", "/api/v1/runs/approve",
              "/api/v1/approvals", "/pending/approve")


async def test_no_bulk_approval_route(m, make_operator):
    for address in (X, Y):
        await post(m, address)
    (a, *_), (b, *_) = runs(m)
    incident = m.query("SELECT incident_id FROM reflex.runs WHERE id = %s", (a,))[0][0]
    paths = BULK_PATHS + (f"/incidents/{incident}/approve", f"/runs/{a},{b}/approve")

    def snapshot():
        return m.query("SELECT r.state, ap.status FROM reflex.runs r JOIN reflex.approvals ap"
                       " ON ap.run_id = r.id ORDER BY r.id")

    before = snapshot()
    for path in paths:  # the machine port (8470)
        resp = await m.client.post(path, content=b"{}",
                                   headers={"Content-Type": "application/json"})
        assert resp.status_code in (404, 405), (path, resp.status_code)

    op = await make_operator()
    _, password = op.create_user("bulk-approver", approver_of=(TENANT_ZERO_ID,))
    client, token = await op.signed_in("bulk-approver", password)
    if token is None:
        token = csrf_from((await client.get("/")).text)
    for path in paths:  # the operator port (8472), signed in as an approver
        resp = await client.post(path, data={"csrf_token": token, "run_ids": f"{a},{b}"},
                                 headers={"X-Reflex-CSRF": token})
        assert resp.status_code in (404, 405), (path, resp.status_code)
    assert snapshot() == before == [("proposed", "pending"), ("proposed", "pending")]


@pytest.mark.wp17
async def test_card_shows_other_pending_count(m):
    for address in GLOBAL_V4[20:24]:
        await post(m, address)
    last = runs(m)[-1][0]
    assert "Other pending approvals: 3" in _card(m, last)
