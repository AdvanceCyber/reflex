"""AT-001: intake happy path and deduplication (spec 5.4.4, 5.4.5, 9.3) [REQ-INTAKE-001,
REQ-INTAKE-002, REQ-INTAKE-008, REQ-LED-003].

Includes the QA-add cases ADV-INT-16 (replay inside the window), ADV-INT-18
(same Wazuh ``id`` with an altered body) and ADV-INT-19 (20 parallel identical
posts), and the P1 hook point of 5.4.4 step 5.
"""

from __future__ import annotations

import asyncio
import copy
import datetime as dt
import hashlib
import json

import pytest

from conftest import MANAGER_NAME, alert_body, load_alert
from reflex.constants import TENANT_ZERO_ID
from reflex.ledger.events import Event
from reflex.ledger.verify import verify_chain
from reflex.services.intake import ProposalOutcome

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-001")]

SELFTEST = "selftest_101470.json"


def _ledger(machine) -> list[tuple]:
    return machine.query(
        "SELECT event_type, actor_type, actor_id, subject, payload FROM reflex.ledger"
        " ORDER BY seq"
    )


async def test_happy_and_duplicate(machine):
    alert = load_alert(SELFTEST)
    body = alert_body(alert)
    headers = machine.headers(body)
    before = machine.counts()

    first = await machine.post(body, headers=headers)
    assert first.status_code == 202
    data = first.json()
    assert set(data) == {"alert_id", "incident_id", "duplicate"}
    assert data["duplicate"] is False
    after_first = machine.counts()
    assert after_first["alerts"] == before["alerts"] + 1
    assert after_first["incidents"] == before["incidents"] + 1
    assert after_first["ledger"] == before["ledger"] + 2
    events = [row[0] for row in _ledger(machine)]
    assert events == ["alert_received", "incident_opened"]

    # The identical signed request again (ADV-INT-16): 200 duplicate, nothing written.
    second = await machine.post(body, headers=headers)
    assert second.status_code == 200
    assert second.json() == {**data, "duplicate": True}
    assert machine.counts() == after_first
    assert machine.ctx.sampler.failures() == {}


async def test_stored_row_matches_the_alert(machine):
    alert = load_alert(SELFTEST)
    body = alert_body(alert)
    resp = await machine.post(body)
    assert resp.status_code == 202
    alert_id = resp.json()["alert_id"]
    (row,) = machine.query(
        "SELECT tenant_id::text, manager_name, wazuh_alert_id, wazuh_timestamp, rule_id,"
        " rule_level, rule_description, agent_id, agent_name, host(srcip), srcip_raw,"
        " srcip_invalid, raw, raw_sha256, received_at FROM reflex.alerts WHERE id = %s",
        (alert_id,),
    )
    (tenant, manager, wazuh_id, wazuh_ts, rule_id, level, desc, agent_id, agent_name, srcip,
     srcip_raw, srcip_invalid, raw, raw_sha256, received_at) = row
    assert tenant == TENANT_ZERO_ID
    assert manager == MANAGER_NAME
    # The P-02.2 live forms: id 1797174609.2253669, timestamp ...860+0000.
    assert wazuh_id == "1797174609.2253669"
    assert wazuh_ts.isoformat() == "2026-12-13T15:10:09.860000+00:00"
    assert (rule_id, level, desc) == ("101470", 10, alert["rule"]["description"])
    assert (agent_id, agent_name) == ("013", "reflex-test-01")
    assert (srcip, srcip_raw, srcip_invalid) == ("198.51.100.23", None, False)
    assert raw == alert
    assert bytes(raw_sha256) == hashlib.sha256(body).digest()
    assert received_at is not None


async def test_ledger_entries(machine):
    alert = load_alert(SELFTEST)
    body = alert_body(alert)
    data = (await machine.post(body)).json()
    received, opened = _ledger(machine)
    assert received[:3] == ("alert_received", "machine", "intake:k1")
    assert received[3] == {"alert_id": data["alert_id"], "incident_id": data["incident_id"]}
    assert received[4] == {
        "wazuh_alert_id": "1797174609.2253669",
        "manager": MANAGER_NAME,
        "rule_id": "101470",
        "rule_level": 10,
        "agent_id": "013",
        "srcip": "198.51.100.23",
        "srcip_invalid": 0,
        "raw_sha256": hashlib.sha256(body).hexdigest(),
    }
    assert opened[0] == "incident_opened"
    assert opened[3] == {"incident_id": data["incident_id"]}
    assert opened[4] == {"group_key_type": "srcip", "group_key": "srcip:198.51.100.23"}
    with machine.db.connect("app") as conn:
        result = verify_chain(conn)
    assert result.ok and result.entries_checked == 2


async def test_second_alert_attaches_with_one_ledger_entry(machine):
    first = load_alert(SELFTEST)
    second = copy.deepcopy(first)
    second["id"] = "1797174611.2253999"
    second["rule"]["level"] = 12
    a = (await machine.post(first)).json()
    b = await machine.post(second)
    assert b.status_code == 202
    assert b.json()["incident_id"] == a["incident_id"]
    assert [row[0] for row in _ledger(machine)] == [
        "alert_received", "incident_opened", "alert_received"]
    (inc,) = machine.query(
        "SELECT alert_count, max_level, rule_ids, agent_ids FROM reflex.incidents")
    assert inc == (2, 12, ["101470"], ["013"])


async def test_altered_body_same_id_is_duplicate(machine):
    """ADV-INT-18: stored raw and raw_sha256 are unchanged; no ledger entry."""
    alert = load_alert(SELFTEST)
    body = alert_body(alert)
    data = (await machine.post(body)).json()
    before = machine.counts()
    altered = copy.deepcopy(alert)
    altered["data"]["srcip"] = "203.0.113.200"  # another group key as well
    altered["rule"]["description"] = "changed"
    resp = await machine.post(altered)
    assert resp.status_code == 200
    assert resp.json() == {**data, "duplicate": True}
    assert machine.counts() == before
    ((raw, sha),) = machine.query("SELECT raw, raw_sha256 FROM reflex.alerts")
    assert raw == alert
    assert bytes(sha) == hashlib.sha256(body).digest()


async def test_parallel_identical_posts(make_machine):
    """ADV-INT-19: exactly one 202 and nineteen 200; one row; ledger +2."""
    machine = await make_machine(pool_size=8)
    body = alert_body(load_alert(SELFTEST))
    headers = machine.headers(body)
    responses = await asyncio.gather(*(machine.post(body, headers=headers) for _ in range(20)))
    codes = sorted(r.status_code for r in responses)
    assert codes == [200] * 19 + [202]
    ids = {(r.json()["alert_id"], r.json()["incident_id"]) for r in responses}
    assert len(ids) == 1
    counts = machine.counts()
    assert (counts["alerts"], counts["incidents"], counts["ledger"]) == (1, 1, 2)


async def test_parallel_same_id_other_group_key_hits_unique_backstop(make_machine):
    """Same (tenant, manager, id) under different group keys: the UNIQUE backstop answers 200."""
    machine = await make_machine(pool_size=8)
    base = load_alert(SELFTEST)
    bodies = []
    for n in range(8):
        variant = copy.deepcopy(base)
        variant["data"]["srcip"] = f"198.51.100.{100 + n}"
        bodies.append(alert_body(variant))
    responses = await asyncio.gather(*(machine.post(b) for b in bodies))
    codes = sorted(r.status_code for r in responses)
    assert codes == [200] * 7 + [202]
    assert len({r.json()["alert_id"] for r in responses}) == 1
    counts = machine.counts()
    assert (counts["alerts"], counts["incidents"], counts["ledger"]) == (1, 1, 2)


async def test_phase1_writes_no_runs_or_approvals(machine):
    """REQ-INTAKE-008: P1 disabled for every tenant (seed) -> step 5 writes nothing."""
    for name in (SELFTEST, "sshd_bruteforce_5763.json"):
        assert (await machine.post(load_alert(name))).status_code == 202
    counts = machine.counts()
    assert (counts["runs"], counts["approvals"]) == (0, 0)
    assert {row[0] for row in _ledger(machine)} == {"alert_received", "incident_opened"}


async def test_p1_enabled_runs_the_proposal_hook_in_the_transaction(machine):
    """5.4.4 step 5: with P1 enabled the T1 event is the third ledger entry, same tx."""
    calls = []

    async def hook(conn, ctx):
        calls.append(ctx)
        return ProposalOutcome(
            event=Event("proposal_skipped", ctx.tenant_id, "machine", "intake:k1",
                        {"incident_id": ctx.incident_id, "alert_id": ctx.alert_id},
                        {"reason": "dispatch_disabled", "srcip": ctx.srcip.text,
                         "agent_id": ctx.alert.agent.id, "rule_id": ctx.alert.rule.id}),
            run_id=None,
        )

    machine.ctx.proposal_hook = hook
    with machine.db.connect("super") as conn:
        conn.execute("UPDATE reflex.tenant_playbooks SET enabled = true")
    assert (await machine.post(load_alert(SELFTEST))).status_code == 202
    # No valid srcip: the hook is not reached.
    assert (await machine.post(load_alert("manager_syscheck_550.json"))).status_code == 202
    assert len(calls) == 1
    assert calls[0].srcip.text == "198.51.100.23"
    assert [row[0] for row in _ledger(machine)] == [
        "alert_received", "incident_opened", "proposal_skipped",
        "alert_received", "incident_opened"]


async def test_failure_in_transaction_rolls_back_everything(machine):
    """REQ-LED-003: an exception in step 5 leaves no alert, incident or ledger row."""
    async def hook(conn, ctx):
        raise RuntimeError("injected")

    machine.ctx.proposal_hook = hook
    with machine.db.connect("super") as conn:
        conn.execute("UPDATE reflex.tenant_playbooks SET enabled = true")
    before = machine.counts()
    resp = await machine.post(load_alert(SELFTEST))
    assert resp.status_code == 500
    body = resp.json()
    assert body["error"] == "internal" and len(body["request_id"]) == 32
    assert resp.headers["x-request-id"] == body["request_id"]
    assert machine.counts() == before


async def test_threshold_is_configurable(make_machine):
    machine = await make_machine(env={"REFLEX_INTAKE_MIN_LEVEL": "12"})
    resp = await machine.post(load_alert(SELFTEST))
    assert resp.status_code == 200
    assert resp.json() == {"ignored": "below_threshold"}
    assert machine.counts()["alerts"] == 0


@pytest.mark.parametrize(
    ("stamp", "expected"),
    [
        ("2026-12-13T15:10:09.860+0000", "2026-12-13T15:10:09.860000+00:00"),
        ("2026-12-13T15:10:09.860Z", "2026-12-13T15:10:09.860000+00:00"),
        ("2026-12-13T16:10:09.123456+0100", "2026-12-13T15:10:09.123456+00:00"),
    ],
)
async def test_wazuh_timestamp_stored_in_utc(machine, stamp, expected):
    alert = load_alert(SELFTEST)
    alert["timestamp"] = stamp
    assert (await machine.post(alert)).status_code == 202
    ((stored,),) = machine.query("SELECT wazuh_timestamp FROM reflex.alerts")
    assert stored == dt.datetime.fromisoformat(expected)


async def test_last_alert_received_moves_on_every_accepted_alert(machine):
    """REQ-INTAKE-006 source: max(alerts.received_at) moves with every accepted alert."""
    await machine.post(load_alert(SELFTEST))
    ((first,),) = machine.query("SELECT max(received_at) FROM reflex.alerts")
    await machine.post(load_alert("sshd_bruteforce_5763.json"))
    ((second,),) = machine.query("SELECT max(received_at) FROM reflex.alerts")
    assert second > first


async def test_machine_app_surface(machine):
    """Only machine routes: operator paths and API docs are 404 (REQ-SEC-001, CISO-019)."""
    for path in ("/login", "/pending", "/docs", "/redoc", "/openapi.json", "/api/v1/status"):
        resp = await machine.client.get(path)
        assert resp.status_code == 404, path
    resp = await machine.client.get("/api/v1/intake/wazuh")
    assert resp.status_code == 405
    assert len(resp.headers["x-request-id"]) == 32
    assert json.loads(resp.text) == {"detail": "Method Not Allowed"}
