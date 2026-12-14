"""AT-030: REQ-PB-003 checks 1 to 9 and T1 through the real intake route (spec 10.3, 4.2,
3.6) [REQ-PB-003, REQ-PB-004, REQ-PB-005, REQ-TEST-004, REQ-CISO-003, REQ-CISO-008].

Every case posts a signed alert to ``/api/v1/intake/wazuh`` with P1 enabled and
asserts the exact ledger entry: ``proposal_skipped(<reason>)`` for the first
failing check, or ``proposal_created`` with the action snapshot, the approval
and the card row. W-A47-02 and W-A47-03 (cooldown after a revalidation
denial, frozen database time) are here too.
"""

from __future__ import annotations

import datetime as dt
import hashlib

import pytest
import rfc8785

from conftest import TEST_AGENT_ID, TEST_AGENT_NAME, insert_proposal, insert_run
from p1_support import (
    GLOBAL_V4,
    GLOBAL_V6_NET,
    MACHINE_ENV,
    alert,
    assert_unseeded,
    disable_p1,
    enable_p1,
    last_outcome,
    ledger,
    post,
    runs,
    set_setting,
    skip_reasons,
)
from reflex.constants import TENANT_ZERO_ID
from reflex.services.revalidation import revalidate_pending
from reflex.telegram.cards import LABEL_APPROVE, LABEL_DENY

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-030")]

X, Y = GLOBAL_V4[0], GLOBAL_V4[1]


@pytest.fixture
async def m(make_machine):
    machine = await make_machine(env=MACHINE_ENV, pool_size=1)
    enable_p1(machine.db)
    assert_unseeded(X, Y)
    return machine


def _super(m, text: str, params: tuple = ()) -> None:
    with m.db.connect("super") as conn:
        conn.execute(text, params)


def _setting(m, key: str, value) -> None:
    with m.db.connect("super") as conn:
        set_setting(conn, key, value)


async def _expect_skip(m, srcip: str, reason: str, **fields) -> None:
    before = len(runs(m))
    await post(m, srcip, **fields)
    event, payload = last_outcome(m)
    assert (event, payload["reason"]) == ("proposal_skipped", reason), payload
    assert len(runs(m)) == before


# --------------------------------------------------------------------------
# The pass case: snapshot, digest, approval, card (3.6, 4.2 T1)
# --------------------------------------------------------------------------
async def test_proposal_created_with_snapshot_approval_and_card(m):
    body = await post(m, X)
    (run_id, state, srcip, key), = runs(m)
    assert (state, srcip, key) == ("proposed", f"{X}/32", X)
    action, digest, pv_id, created, updated, trigger = m.query(
        "SELECT action, action_digest, playbook_version_id, created_at, updated_at,"
        " trigger_alert_id FROM reflex.runs WHERE id = %s", (run_id,))[0]
    assert action == {"srcip": X, "agent_id": TEST_AGENT_ID, "agent_name": TEST_AGENT_NAME,
                      "block_duration_s": 3600, "playbook_version_id": str(pv_id)}
    assert bytes(digest) == hashlib.sha256(rfc8785.dumps(action)).digest()
    assert created == updated and str(trigger) == body["alert_id"]

    (approval_id, status, tier, a_created, deadline), = m.query(
        "SELECT id, status, tier, created_at, deadline FROM reflex.approvals WHERE run_id = %s",
        (run_id,))
    assert (status, tier) == ("pending", "one_tap")
    assert a_created == created and deadline - created == dt.timedelta(seconds=900)

    (chat, priority, text, buttons, card_approval), = m.query(
        "SELECT chat_id, priority, desired_text, desired_buttons, approval_id"
        " FROM reflex.telegram_messages WHERE run_id = %s AND kind = 'card'", (run_id,))
    assert chat == m.ctx.settings.approval_chat_id and priority == 1
    assert card_approval == approval_id
    assert [b["label"] for b in buttons] == [LABEL_APPROVE, LABEL_DENY]
    assert X in text and TEST_AGENT_NAME in text

    events = [r[1] for r in ledger(m)]
    assert events == ["alert_received", "incident_opened", "proposal_created"]
    (_, _, actor_type, actor_id, subject, payload), = ledger(m, "proposal_created")
    assert (actor_type, actor_id) == ("machine", "intake:k1")
    assert subject == {"incident_id": body["incident_id"], "run_id": str(run_id),
                       "approval_id": str(approval_id), "alert_id": body["alert_id"]}
    assert payload["action_digest"] == bytes(digest).hex()
    assert payload["srcip"] == X and payload["agent_id"] == TEST_AGENT_ID
    assert payload["block_duration_s"] == 3600 and payload["playbook_version_id"] == str(pv_id)


async def test_ipv4_mapped_alert_proposes_the_ipv4_address(m):
    await post(m, f"::ffff:{X}")
    (_, _, srcip, key), = runs(m)
    assert (srcip, key) == (f"{X}/32", X)
    assert last_outcome(m)[1]["srcip"] == X


async def test_ipv6_proposal_key_is_the_64(m):
    address = GLOBAL_V6_NET.replace("::/64", "::1")
    assert_unseeded(address)
    await post(m, address)
    (_, _, srcip, key), = runs(m)
    assert key == GLOBAL_V6_NET and srcip == f"{address}/128"


# --------------------------------------------------------------------------
# Checks 1 to 5
# --------------------------------------------------------------------------
async def test_check1_dispatch_disabled(m):
    _setting(m, "dispatch_enabled", False)
    await _expect_skip(m, X, "dispatch_disabled")
    (_, _, actor_type, actor_id, _, payload), = ledger(m, "proposal_skipped")
    assert (actor_type, actor_id) == ("machine", "intake:k1")
    assert payload == {"reason": "dispatch_disabled", "srcip": X, "agent_id": TEST_AGENT_ID,
                       "rule_id": "101470"}


async def test_check1_integrity_failed_and_gate_failed(m):
    _setting(m, "integrity_failed", True)
    await _expect_skip(m, X, "dispatch_disabled")
    _setting(m, "integrity_failed", False)
    _setting(m, "test_agent_gate", {"failed": True, "alert_id": None, "detected_at": None,
                                    "baseline_received_at": None, "baseline_alert_id": None})
    await _expect_skip(m, X, "dispatch_disabled")


async def test_check1_precedes_every_other_check(m):
    _setting(m, "dispatch_enabled", False)
    await _expect_skip(m, "1.1.1.1", "dispatch_disabled", rule_id="5763")


async def test_check2_rule_not_eligible(m):
    await _expect_skip(m, X, "rule_not_eligible", rule_id="5763")


@pytest.mark.parametrize("address", ["10.0.0.5", "192.0.2.5", "198.51.100.23", "::ffff:10.0.0.5",
                                     "100.64.3.4", "2001:db8::1", "127.0.0.1", "fc00::1"])
async def test_check3_not_global(m, address):
    await _expect_skip(m, address, "not_global")


@pytest.mark.parametrize("address", ["104.16.1.1", "::ffff:104.16.1.1", "149.154.167.220"])
async def test_check4_allowlisted_seeded(m, address):
    await _expect_skip(m, address, "allowlisted")


async def test_check4_allowlisted_tenant_entry(m):
    _super(m, "INSERT INTO reflex.allowlist_entries (tenant_id, cidr, category, note, created_by)"
              " VALUES (%s, '45.77.10.64/28', 'other', 'test range', 'test')", (TENANT_ZERO_ID,))
    await _expect_skip(m, GLOBAL_V4[70], "allowlisted")
    await post(m, GLOBAL_V4[90])
    assert last_outcome(m)[0] == "proposal_created"


@pytest.mark.parametrize("agent_id, agent_name", [
    ("000", "wazuh.manager"), ("008", "web-08"), ("011", TEST_AGENT_NAME),
    (TEST_AGENT_ID, "reflex-test-02"), (TEST_AGENT_ID, "Reflex-Test-01"),
])
async def test_check5_target_not_enabled(m, agent_id, agent_name):
    # 008 is in target_agent_ids by direct database edit (AT-073, ADV-GATE-05).
    _super(m, "UPDATE reflex.tenant_playbooks SET target_agent_ids = '{013,008,011}'")
    await _expect_skip(m, X, "target_not_enabled", agent_id=agent_id, agent_name=agent_name)


async def test_check5_with_attestation_on_any_listed_agent_but_never_000(m):
    _super(m, "UPDATE reflex.tenant_playbooks SET target_agent_ids = '{013,008}'")
    _setting(m, "action_attestation", True)
    await post(m, X, agent_id="008", agent_name="web-08")
    assert last_outcome(m)[0] == "proposal_created"
    await _expect_skip(m, Y, "target_not_enabled", agent_id="000", agent_name="wazuh.manager")
    await _expect_skip(m, GLOBAL_V4[2], "target_not_enabled", agent_id="011",
                       agent_name="web-01")


async def test_check5_unpinned_machine_enables_no_target(make_machine):
    m = await make_machine(pool_size=1)  # no REFLEX_TEST_AGENT_ID
    enable_p1(m.db)
    await _expect_skip(m, X, "target_not_enabled")


# --------------------------------------------------------------------------
# Checks 6 to 9
# --------------------------------------------------------------------------
async def test_check6_already_in_flight_at_two_hours(m):
    two_h = m.query("SELECT now() - interval '2 hours'")[0][0]
    with m.db.connect("app") as conn:
        insert_run(conn, "active", srcip=X, created_at=two_h, updated_at=two_h)
    await _expect_skip(m, X, "already_in_flight")
    await _expect_skip(m, f"::ffff:{X}", "already_in_flight")


async def test_check6_pending_proposal_is_in_flight(m):
    await post(m, X)
    await _expect_skip(m, X, "already_in_flight")
    assert skip_reasons(m) == ["already_in_flight"]


async def test_check7_cooldown_on_updated_at(m):
    now = m.query("SELECT now()")[0][0]
    with m.db.connect("app") as conn:
        insert_run(conn, "denied", srcip=X, created_at=now - dt.timedelta(hours=3),
                   updated_at=now - dt.timedelta(seconds=100))
        insert_run(conn, "expired", srcip=Y, created_at=now - dt.timedelta(hours=3),
                   updated_at=now - dt.timedelta(seconds=1000))
    await _expect_skip(m, X, "cooldown")
    await post(m, Y)  # 1000 s after its last change: cooled down
    assert last_outcome(m)[0] == "proposal_created"


async def test_check8_rate_limited_at_twenty_pending(m):
    now = m.query("SELECT now()")[0][0]
    with m.db.connect("app") as conn:
        for i in range(20):
            insert_proposal(conn, srcip=f"203.0.113.{i + 1}", created_at=now,
                            deadline=now + dt.timedelta(seconds=900))
    await _expect_skip(m, X, "rate_limited")


async def test_check9_active_cap_at_fifty(m):
    with m.db.connect("app") as conn:
        for i in range(49):
            insert_run(conn, "active", srcip=f"203.0.113.{i + 1}")
    await post(m, X)
    assert last_outcome(m)[0] == "proposal_created"
    with m.db.connect("app") as conn:
        insert_run(conn, "callback_timeout", srcip="203.0.113.200")
    await _expect_skip(m, Y, "active_cap")


async def test_p1_disabled_writes_nothing_for_t1(m):
    disable_p1(m.db)
    await post(m, X)
    assert runs(m) == [] and skip_reasons(m) == []
    assert [r[1] for r in ledger(m)] == ["alert_received", "incident_opened"]


async def test_no_srcip_writes_nothing_for_t1(m):
    a = alert(X)
    del a["data"]["srcip"]
    resp = await m.post(a)
    assert resp.status_code == 202
    assert runs(m) == [] and skip_reasons(m) == []


# --------------------------------------------------------------------------
# W-A47-02 / W-A47-03: cooldown after a revalidation denial (frozen time)
# --------------------------------------------------------------------------
async def test_cooldown_after_revalidation_denial(m):
    await post(m, X)
    (run_id, *_), = runs(m)
    _setting(m, "dispatch_enabled", False)
    outcome = await revalidate_pending(m.pool, m.ctx.settings, test_mode=True)
    assert outcome.denied == [(str(run_id), "dispatch_disabled")]
    denied_at = m.query("SELECT updated_at FROM reflex.runs WHERE id = %s", (run_id,))[0][0]

    # W-A47-03: the switch still on, the alert for X reports check 1, not check 7.
    await m.freeze(denied_at + dt.timedelta(seconds=60))
    await _expect_skip(m, X, "dispatch_disabled")

    _setting(m, "dispatch_enabled", True)
    await _expect_skip(m, X, "cooldown")
    await post(m, Y)  # another address gets a proposal at once
    assert last_outcome(m)[0] == "proposal_created"
    await m.freeze(denied_at + dt.timedelta(seconds=899))
    await _expect_skip(m, X, "cooldown")
    await m.freeze(denied_at + dt.timedelta(seconds=901))
    await post(m, X)
    event, payload = last_outcome(m)
    assert event == "proposal_created" and payload["srcip"] == X
    assert m.query("SELECT updated_at FROM reflex.runs WHERE id = %s",
                   (run_id,))[0][0] == denied_at  # W-A47-04: nothing touched it since


async def test_revalidation_denies_after_p1_is_disabled_and_keeps_valid_ones(m):
    await post(m, X)
    (run_id, *_), = runs(m)
    assert (await revalidate_pending(m.pool, m.ctx.settings, test_mode=True)).denied == []
    disable_p1(m.db)
    outcome = await revalidate_pending(m.pool, m.ctx.settings, test_mode=True)
    assert outcome.denied == [(str(run_id), "target_not_enabled")]
    assert m.query("SELECT decided_reason FROM reflex.approvals WHERE run_id = %s",
                   (run_id,)) == [("revalidation:target_not_enabled",)]


async def test_t1_entries_follow_alert_received_in_one_append(m):
    _setting(m, "dispatch_enabled", False)
    await post(m, X)
    await post(m, X)
    events = [r[1] for r in ledger(m)]
    assert events == ["alert_received", "incident_opened", "proposal_skipped",
                      "alert_received", "proposal_skipped"]
