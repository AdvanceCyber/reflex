"""AT-071 (page part): the approved action is the proposed action (spec 3.6, 4.2 T2/T3r,
5.10.4, 10.3; QA ADV-TG-14 page variants, ADV-MISC-06, W-A47-01, W-A47-07)
[REQ-CISO-003, REQ-CISO-004].

- the page digest binds the decision to the action snapshot: a changed or
  malformed ``action_digest`` is 409 ``action_mismatch`` with no state change;
- ``runs.action`` and ``runs.action_digest`` cannot be changed by ``reflex_app``;
- an approve whose proposal no longer passes revalidation is T3r: run and
  approval ``denied`` by ``system:revalidation`` (kill switch, allowlist, P1
  disabled, target change, rule removed);
- the tick denies a pending proposal within one tick of ``reflex dispatch
  disable`` (W-A47-01), and an approve racing that denial has one outcome.

Under marker ``wp15`` (AT-071 "(full)"): the dispatched JWT carries the snapshot
duration, not the current playbook setting; a claim after a target change is
409 ``revalidation:target_not_enabled``; a claim 301 s after the decision is 409
``stale_approval`` (300 s is accepted). ``dispatch_blocked`` for a stale approval
and ``dispatch_failed`` after ``exp`` are WP-14's cases in ``tests/dispatch/``.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import re

import psycopg
import pytest

import engine_support
from approvals_support import approve, build
from p1_support import GLOBAL_V4, assert_unseeded
from reflex.constants import TENANT_ZERO_ID
from reflex.worker.scheduler import Scheduler, production_steps

pytestmark = [pytest.mark.anyio, pytest.mark.wp13, pytest.mark.at("AT-071")]

A, B = GLOBAL_V4[30:32]


@pytest.fixture
async def ap(make_machine, make_operator):
    assert_unseeded(A, B)
    return await build(make_machine, make_operator)


async def _approver_client(ap, name: str = "alice"):
    user_id = ap.approver(name)
    client, token = await ap.signed_in(name)
    return user_id, client, token


# --------------------------------------------------------------------------
# Digest binding (REQ-CISO-003)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("presented", [
    "0" * 64,                      # well formed, another action
    "not-a-digest",                # malformed
    "",                            # empty
    None,                          # absent
])
async def test_changed_or_malformed_digest_is_action_mismatch(ap, presented):
    ids = await ap.proposal(A)
    user_id, client, token = await _approver_client(ap)
    data = {"csrf_token": token}
    if presented is not None:
        data["action_digest"] = presented

    response = await client.post(f"/runs/{ids['run_id']}/approve", data=data)

    assert response.status_code == 409
    assert "The action changed since this page loaded. Reload and check it." in response.text
    run = ap.run(ids["run_id"])
    assert (run["state"], run["approval"]) == ("proposed", "pending")
    (refusal,) = ap.refusals(ids["run_id"])
    assert (refusal["decision"], refusal["reason"], refusal["channel"]) == (
        "approve", "action_mismatch", "reflex")
    assert refusal["presented_identifier"] == f"user:{user_id}"
    assert ap.ledger("decision_accepted") == []


async def test_uppercase_digest_is_not_the_stored_hex(ap):
    ids = await ap.proposal(A)
    _uid, client, token = await _approver_client(ap)
    response = await approve(client, ids["run_id"], token, ids["digest"].upper())
    assert response.status_code == 409
    assert [r["reason"] for r in ap.refusals()] == ["action_mismatch"]


async def test_the_page_digest_is_the_stored_snapshot_digest(ap):
    ids = await ap.proposal(A)
    _uid, client, token = await _approver_client(ap)
    page = await client.get(f"/incidents/{ids['incident_id']}")
    shown = re.search(r'name="action_digest" value="([0-9a-f]{64})"', page.text).group(1)
    assert shown == ids["digest"]
    assert (await approve(client, ids["run_id"], token, shown)).status_code == 303
    assert ap.run(ids["run_id"])["state"] == "approved"


async def test_deny_needs_no_digest(ap):
    ids = await ap.proposal(A)
    _uid, client, token = await _approver_client(ap)
    response = await client.post(f"/runs/{ids['run_id']}/deny",
                                 data={"csrf_token": token, "action_digest": "0" * 64})
    assert response.status_code == 303
    assert ap.run(ids["run_id"])["state"] == "denied"


# --------------------------------------------------------------------------
# Snapshot immutability (ADV-MISC-06, REQ-DATA-006)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("statement", [
    "UPDATE reflex.runs SET action = jsonb_set(action, '{block_duration_s}', '86400')"
    " WHERE id = %s",
    "UPDATE reflex.runs SET action_digest = sha256('x'::bytea) WHERE id = %s",
])
async def test_reflex_app_cannot_change_the_snapshot(ap, statement):
    ids = await ap.proposal(A)
    with ap.operator.db.connect("app") as conn, pytest.raises(psycopg.Error):
        conn.execute(statement, (ids["run_id"],))
    digest = ap.query("SELECT encode(action_digest, 'hex') FROM reflex.runs WHERE id = %s",
                      (ids["run_id"],))[0][0]
    assert digest == ids["digest"]


# --------------------------------------------------------------------------
# Revalidation at decision: T3r (REQ-CISO-004, ADV-TG-14 page variants)
# --------------------------------------------------------------------------
def _kill_switch(ap):
    ap.operator.set_setting("dispatch_enabled", False)


def _allowlist(ap):
    ap.execute("INSERT INTO reflex.allowlist_entries (tenant_id, cidr, category, note,"
               " created_by) VALUES (%s, %s, 'other', 'test', 'test')",
               (TENANT_ZERO_ID, f"{A}/32"))


def _p1_disabled(ap):
    ap.execute("UPDATE reflex.tenant_playbooks SET enabled = false")


def _target_changed(ap):
    ap.execute("UPDATE reflex.tenant_playbooks SET target_agent_ids = '{014}'")


def _rule_removed(ap):
    ap.execute("UPDATE reflex.tenant_playbooks SET trigger_rule_ids = '{101471}'")


@pytest.mark.parametrize(("change", "reason"), [
    (_kill_switch, "dispatch_disabled"),
    (_allowlist, "allowlisted"),
    (_p1_disabled, "target_not_enabled"),
    (_target_changed, "target_not_enabled"),
    (_rule_removed, "rule_not_eligible"),
])
async def test_approve_after_a_config_change_is_t3r(ap, change, reason):
    ids = await ap.proposal(A)
    user_id, client, token = await _approver_client(ap)
    change(ap)

    response = await approve(client, ids["run_id"], token, ids["digest"])

    assert response.status_code == 409
    assert f"Proposal no longer valid ({reason})." in response.text
    run = ap.run(ids["run_id"])
    full = f"revalidation:{reason}"
    assert (run["state"], run["state_reason"], run["approval"]) == ("denied", full, "denied")
    assert (run["decided_reason"], run["decided_channel"], run["decided_by"]) == (
        full, "reflex", None)
    (decision, outcome, why, channel, reflex_user, approver, presented, _d, _at), = \
        ap.decisions(ids["run_id"])
    assert (decision, outcome, why, channel) == ("approve", "refused", full, "reflex")
    assert (reflex_user, approver, presented) == (user_id, ap.approver_id(user_id),
                                                  f"user:{user_id}")
    (_s, _t, actor_type, actor_id, _subj, payload), = ap.ledger("decision_refused")
    assert (actor_type, actor_id) == ("system", "system:revalidation")
    assert (payload["decision"], payload["reason"], payload["channel"],
            payload["presented_identifier"]) == ("approve", full, "reflex", f"user:{user_id}")
    text, buttons, _v, priority = ap.card(ids["run_id"])
    assert f"Status: Denied: proposal no longer valid ({reason}). No action taken." in text
    assert (buttons, priority) == ([], 0)
    assert ap.ledger("decision_accepted") == []


async def test_deny_is_not_revalidated(ap):
    ids = await ap.proposal(A)
    _uid, client, token = await _approver_client(ap)
    _kill_switch(ap)
    response = await client.post(f"/runs/{ids['run_id']}/deny", data={"csrf_token": token})
    assert response.status_code == 303
    run = ap.run(ids["run_id"])
    assert (run["state"], run["decided_reason"]) == ("denied", None)
    (_s, _t, _a, _i, _subj, payload), = ap.ledger("decision_accepted")
    assert payload["decision"] == "denied"


# --------------------------------------------------------------------------
# The tick after `reflex dispatch disable` (W-A47-01) and the race (W-A47-07)
# --------------------------------------------------------------------------
async def test_dispatch_disable_denies_a_pending_proposal_within_one_tick(ap, cli,
                                                                         make_worker):
    ids = await ap.proposal(A)
    worker = await make_worker()
    assert cli("dispatch", "disable").code == 0
    before = ap.query("SELECT clock_timestamp()")[0][0]

    await Scheduler(worker.ctx, production_steps()).tick()

    run = ap.run(ids["run_id"])
    assert (run["state"], run["approval"]) == ("denied", "denied")
    assert (run["decided_reason"], run["decided_channel"], run["decided_by"]) == (
        "revalidation:dispatch_disabled", "system", None)
    (decision, outcome, why, channel, reflex_user, approver, presented, _d, decided_at), = \
        ap.decisions(ids["run_id"])
    assert (decision, outcome, why, channel, presented) == (
        "none", "refused", "revalidation:dispatch_disabled", "system", "system:revalidation")
    assert (reflex_user, approver) == (None, None)
    (_s, _t, actor_type, actor_id, _subj, payload), = ap.ledger("decision_refused")
    assert (actor_type, actor_id) == ("system", "system:revalidation")
    assert payload["channel"] == "system" and payload["decision"] == "none"
    assert (decided_at - before).total_seconds() < 10
    text, buttons, _v, _p = ap.card(ids["run_id"])
    assert "Denied: proposal no longer valid (dispatch_disabled)" in text and buttons == []
    assert ap.ledger("dispatch_attempted") == []


async def test_approve_racing_the_tick_denial_has_exactly_one_outcome(ap, make_worker):
    ids = await ap.proposal(A)
    _uid, client, token = await _approver_client(ap)
    worker = await make_worker()
    _kill_switch(ap)

    response, _tick = await asyncio.gather(
        approve(client, ids["run_id"], token, ids["digest"]),
        Scheduler(worker.ctx, production_steps()).tick())

    assert response.status_code == 409
    run = ap.run(ids["run_id"])
    assert (run["state"], run["decided_reason"]) == ("denied", "revalidation:dispatch_disabled")
    reasons = [r["reason"] for r in ap.refusals(ids["run_id"])]
    assert reasons.count("revalidation:dispatch_disabled") == 1
    assert reasons in (["revalidation:dispatch_disabled"],
                       ["revalidation:dispatch_disabled", "already_decided"])
    assert ap.ledger("decision_accepted") == []


# --------------------------------------------------------------------------
# WP-15 (AT-071 full): the dispatched JWT and the claim (spec 5.5.3, 5.6)
# --------------------------------------------------------------------------
C, D = GLOBAL_V4[32:34]


@pytest.fixture
async def engine(make_worker, make_machine):
    assert_unseeded(C, D)
    return await engine_support.build(make_worker, make_machine, block_duration_s=3600)


def _claim_refusals(env, run_id: str) -> list[str]:
    return [p["reason"] for p in env.payloads("nonce_claim_refused", run_id)]


@pytest.mark.wp15
async def test_the_snapshot_duration_is_dispatched_not_the_current_setting(engine):
    """The action approved is the action executed: 900 s in the snapshot, 3600 s in config."""
    d = await engine.dispatched(C, block_duration_s=900)
    assert engine.query("SELECT block_duration_s FROM reflex.tenant_playbooks") == [(3600,)]
    assert d.claims["block_until"] - d.claims["iat"] == 900
    run = engine.run(d.run_id)
    assert (run["block_expires_at"] - run["dispatched_at"]).total_seconds() == 900
    assert (await engine.claim(d)).status_code == 200
    assert (await engine.callback(d)).status_code == 200
    run = engine.run(d.run_id)
    assert run["state"] == "active"
    (snapshot,), = engine.query("SELECT action FROM reflex.runs WHERE id = %s", (d.run_id,))
    assert snapshot["block_duration_s"] == 900


@pytest.mark.wp15
async def test_claim_after_a_target_change_is_409(engine):
    d = await engine.dispatched(C)
    engine.execute("UPDATE reflex.tenant_playbooks SET target_agent_ids = '{014}'")
    response = await engine.claim(d)
    assert (response.status_code, response.json()) == (409, {"error": "claim_refused"})
    assert _claim_refusals(engine, d.run_id) == ["revalidation:target_not_enabled"]
    assert engine.run(d.run_id)["state"] == "dispatched"


@pytest.mark.wp15
@pytest.mark.parametrize(("age_s", "status"), [(300, 200), (301, 409)])
async def test_claim_301_s_after_the_decision_is_409(engine, age_s, status):
    d = await engine.dispatched(D)
    now = engine.worker.db_now().replace(microsecond=0)
    decided = now - dt.timedelta(seconds=age_s)
    engine.execute("UPDATE reflex.approvals SET created_at = %s, decided_at = %s, deadline = %s"
                   " WHERE run_id = %s", (decided - dt.timedelta(seconds=30), decided,
                                          decided + dt.timedelta(seconds=870), d.run_id))
    await engine.machine.freeze(now)
    response = await engine.claim(d)
    assert response.status_code == status
    assert _claim_refusals(engine, d.run_id) == ([] if status == 200 else ["stale_approval"])
