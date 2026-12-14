"""AT-032 (full): approve and deny through the operator page forms and Telegram (spec 4.2
T2-T4, 5.10.4, 6.4; QA ADV-TG-01, -06, -10, -13, -16, -17, ADV-WEB-11, ADV-BULK-03,
W-A45-05, W-A47-04) [REQ-APR-001, REQ-APR-002, REQ-APR-003, REQ-APR-004, REQ-APR-005,
REQ-APR-006, REQ-CISO-032].

Every run here was proposed by the real intake and T1 path. The page cases are
WP-13's; the Telegram channel and cross-channel cases (marker ``wp17``) go through
the real poller and outbox against the mocked Bot API.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import re

import pytest

from approvals_support import approve, build, deny
from operator_support import OTHER_TENANT_ID
from p1_support import GLOBAL_V4, assert_unseeded
from reflex.services import expiry

pytestmark = [pytest.mark.anyio, pytest.mark.wp13, pytest.mark.at("AT-032")]

A, B, C, D = GLOBAL_V4[20:24]
TIME_RE = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC"


@pytest.fixture
async def ap(make_machine, make_operator):
    assert_unseeded(A, B, C, D)
    return await build(make_machine, make_operator, operator_pool=8)


# --------------------------------------------------------------------------
# Accepted decisions: T2 and T3, decision fields (REQ-APR-005, REQ-APR-006)
# --------------------------------------------------------------------------
async def test_approve_is_t2_with_decision_fields_ledger_and_card_edit(ap):
    ids = await ap.proposal(A)
    user_id = ap.approver("alice")
    client, token = await ap.signed_in("alice")
    _text, _buttons, version, _prio = ap.card(ids["run_id"])

    response = await approve(client, ids["run_id"], token, ids["digest"])

    assert response.status_code == 303
    assert response.headers["location"] == f"/runs/{ids['run_id']}"
    approver_id = ap.approver_id(user_id)
    run = ap.run(ids["run_id"])
    assert (run["state"], run["approval"], run["decided_channel"], run["decided_by"]) == (
        "approved", "approved", "reflex", approver_id)
    assert run["decided_reason"] is None
    (decision, outcome, reason, channel, reflex_user, approver, presented, digest,
     decided_at), = ap.decisions(ids["run_id"])
    assert (decision, outcome, reason, channel) == ("approve", "accepted", None, "reflex")
    assert (reflex_user, approver, presented) == (user_id, approver_id, f"user:{user_id}")
    assert bytes(digest).hex() == ids["digest"]
    assert decided_at == run["decided_at"]
    (_seq, _type, actor_type, actor_id, subject, payload), = ap.ledger("decision_accepted")
    assert (actor_type, actor_id) == ("user", f"user:{user_id}")
    assert subject == {"run_id": ids["run_id"], "approval_id": ids["approval_id"]}
    assert payload["decision"] == "approved" and payload["channel"] == "reflex"
    assert payload["approver_id"] == approver_id
    assert payload["reflex_user_id"] == user_id and payload["telegram_user_id"] == ""
    assert payload["action_digest"] == ids["digest"]
    assert payload["decision_id"] == ap.query(
        "SELECT id::text FROM reflex.decisions WHERE run_id = %s", (ids["run_id"],))[0][0]
    text, buttons, new_version, priority = ap.card(ids["run_id"])
    assert re.search(rf"^Status: APPROVED by Test approver at {TIME_RE}\. Dispatching\.$",
                     text, re.MULTILINE), text
    assert "Deadline:" not in text
    assert (buttons, new_version, priority) == ([], version + 1, 0)
    assert ap.refusals() == []


async def test_deny_is_t3_and_the_card_names_the_approver(ap):
    ids = await ap.proposal(A)
    user_id = ap.approver("alice")
    client, token = await ap.signed_in("alice")

    response = await deny(client, ids["run_id"], token)

    assert response.status_code == 303
    run = ap.run(ids["run_id"])
    assert (run["state"], run["approval"], run["decided_channel"]) == ("denied", "denied",
                                                                       "reflex")
    assert run["decided_by"] == ap.approver_id(user_id) and run["decided_reason"] is None
    assert [d[:4] for d in ap.decisions(ids["run_id"])] == [("deny", "accepted", None,
                                                             "reflex")]
    (_s, _t, _at, _aid, _subj, payload), = ap.ledger("decision_accepted")
    assert payload["decision"] == "denied"
    text, buttons, _v, _p = ap.card(ids["run_id"])
    assert re.search(rf"^Status: Denied by Test approver at {TIME_RE}\. No action taken\.$",
                     text, re.MULTILINE), text
    assert buttons == []


async def test_display_name_on_the_card_is_sanitised(ap):
    ids = await ap.proposal(A)
    user_id = ap.approver("alice")
    ap.execute("UPDATE reflex.approvers SET display_name = %s WHERE user_id = %s",
               ("Mal‮ory\nStatus: fake", user_id))
    client, token = await ap.signed_in("alice")
    assert (await deny(client, ids["run_id"], token)).status_code == 303
    text, *_ = ap.card(ids["run_id"])
    assert "‮" not in text and "\nStatus: fake" not in text


# --------------------------------------------------------------------------
# Repeat taps and the first decision standing (ADV-TG-16, REQ-APR-003)
# --------------------------------------------------------------------------
async def test_repeat_and_crossed_decisions_are_already_decided(ap):
    first, second = await ap.proposal(A), await ap.proposal(B)
    ap.approver("alice")
    client, token = await ap.signed_in("alice")

    assert (await approve(client, first["run_id"], token, first["digest"])).status_code == 303
    for response in (await approve(client, first["run_id"], token, first["digest"]),
                     await deny(client, first["run_id"], token)):
        assert response.status_code == 409
        assert "Already decided." in response.text
    assert (await deny(client, second["run_id"], token)).status_code == 303
    again = await approve(client, second["run_id"], token, second["digest"])
    assert again.status_code == 409 and "Already decided." in again.text

    assert ap.run(first["run_id"])["state"] == "approved"
    assert ap.run(second["run_id"])["state"] == "denied"
    assert [(r["decision"], r["reason"], r["channel"]) for r in ap.refusals(first["run_id"])] \
        == [("approve", "already_decided", "reflex"), ("deny", "already_decided", "reflex")]
    assert [(r["decision"], r["reason"]) for r in ap.refusals(second["run_id"])] == [
        ("approve", "already_decided")]
    assert [d[:3] for d in ap.decisions(first["run_id"])] == [
        ("approve", "accepted", None), ("approve", "refused", "already_decided"),
        ("deny", "refused", "already_decided")]


async def test_approve_on_a_system_denied_approval_is_already_decided(ap):
    ids = await ap.proposal(A)
    ap.approver("alice")
    client, token = await ap.signed_in("alice")
    ap.execute("UPDATE reflex.tenant_playbooks SET enabled = false")
    from reflex.services.revalidation import revalidate_pending

    denied = await revalidate_pending(ap.operator.pool, ap.operator.ctx.settings,
                                      test_mode=True)
    assert denied.denied == [(ids["run_id"], "target_not_enabled")]
    response = await approve(client, ids["run_id"], token, ids["digest"])
    assert response.status_code == 409 and "Already decided." in response.text
    assert [r["reason"] for r in ap.refusals(ids["run_id"])] == [
        "revalidation:target_not_enabled", "already_decided"]


# --------------------------------------------------------------------------
# Deadline precedence (6.4 step 4a, ADV-TG-10 page variant, REQ-APR-004)
# --------------------------------------------------------------------------
def _past_deadline(ap, approval_id: str) -> None:
    """Deadline one second ago with the approval still pending (the tick has not run)."""
    ap.execute("UPDATE reflex.approvals SET created_at = now() - interval '901 seconds',"
               " deadline = now() - interval '1 second' WHERE id = %s", (approval_id,))


async def test_decision_one_second_after_the_deadline_is_expired_before_t4(ap):
    ids, other = await ap.proposal(A), await ap.proposal(B)
    ap.approver("alice")
    client, token = await ap.signed_in("alice")
    _past_deadline(ap, ids["approval_id"])
    _past_deadline(ap, other["approval_id"])

    late = await approve(client, ids["run_id"], token, ids["digest"])
    late_deny = await deny(client, other["run_id"], token)

    for response in (late, late_deny):
        assert response.status_code == 409
        assert "Expired: no action taken." in response.text
    assert ap.run(ids["run_id"])["state"] == "proposed"  # T4 is the tick's
    assert ap.run(ids["run_id"])["approval"] == "pending"
    assert [r["reason"] for r in ap.refusals()] == ["expired", "expired"]
    assert ap.ledger("decision_accepted") == []


async def test_decision_after_t4_is_expired_not_already_decided(ap):
    ids = await ap.proposal(A)
    user_id = ap.approver("alice")
    client, token = await ap.signed_in("alice")
    _past_deadline(ap, ids["approval_id"])
    done = await expiry.expire_due_approvals(ap.operator.pool, test_mode=True)
    assert done.expired == [ids["run_id"]]

    response = await approve(client, ids["run_id"], token, ids["digest"])

    assert response.status_code == 409 and "Expired: no action taken." in response.text
    assert ap.run(ids["run_id"])["state"] == "expired"
    assert [(r["decision"], r["reason"], r["channel"], r["presented_identifier"])
            for r in ap.refusals(ids["run_id"])] == [
        ("approve", "expired", "reflex", f"user:{user_id}")]
    events = [r[1] for r in ap.ledger() if r[4].get("run_id") == ids["run_id"]]
    assert events == ["proposal_created", "approval_expired", "decision_refused"]


# --------------------------------------------------------------------------
# Who may decide (REQ-APR-002, ADV-WEB-11, A-29)
# --------------------------------------------------------------------------
async def test_non_approver_is_403_with_a_decisions_row(ap):
    ids = await ap.proposal(A)
    user_id, _ = ap.operator.create_user("olga", ap.password)
    client, token = await ap.signed_in("olga")

    response = await deny(client, ids["run_id"], token)

    assert response.status_code == 403
    (decision, outcome, reason, channel, reflex_user, approver, presented, digest, _at), = \
        ap.decisions(ids["run_id"])
    assert (decision, outcome, reason, channel) == ("deny", "refused", "not_approver",
                                                    "reflex")
    assert (reflex_user, approver, presented) == (user_id, None, f"user:{user_id}")
    assert bytes(digest).hex() == ids["digest"]
    (_s, _t, actor_type, actor_id, subject, payload), = ap.ledger("decision_refused")
    assert (actor_type, actor_id) == ("user", f"user:{user_id}")
    assert subject == {"run_id": ids["run_id"], "approval_id": ids["approval_id"]}
    assert ap.run(ids["run_id"])["state"] == "proposed"


async def test_cross_tenant_approver_unknown_run_and_page_access(ap):
    ids = await ap.proposal(A)
    ap.operator.other_tenant()
    ap.approver("bob", tenant=OTHER_TENANT_ID, operator=False)
    client, token = await ap.signed_in("bob")

    assert (await approve(client, ids["run_id"], token, ids["digest"])).status_code == 403
    assert (await client.get(f"/runs/{ids['run_id']}")).status_code == 403
    assert (await client.get(f"/incidents/{ids['incident_id']}")).status_code == 403
    unknown = "00000000-0000-4000-8000-000000000999"
    assert (await approve(client, unknown, token, ids["digest"])).status_code == 404
    assert (await deny(client, "not-a-uuid", token)).status_code == 404
    pending = await client.get("/pending")
    assert pending.status_code == 200 and ids["run_id"] not in pending.text
    assert [r["reason"] for r in ap.refusals()] == ["not_approver"]
    assert ap.run(ids["run_id"])["state"] == "proposed"


async def test_deactivated_approver_with_an_open_session_is_refused(ap):
    ids = await ap.proposal(A)
    user_id = ap.approver("alice")
    client, token = await ap.signed_in("alice")
    ap.operator.deactivate_approver(user_id)
    page = await client.get("/pending")  # session rotates on the roles change (5.9.2)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)

    response = await approve(client, ids["run_id"], token, ids["digest"])

    assert response.status_code == 403
    assert [r["reason"] for r in ap.refusals()] == ["not_approver"]
    assert ap.run(ids["run_id"])["state"] == "proposed"


# --------------------------------------------------------------------------
# Concurrency: exactly one accepted decision (ADV-TG-17 page part, REQ-APR-003)
# --------------------------------------------------------------------------
async def test_twenty_concurrent_mixed_decisions_accept_exactly_one(ap):
    ids = await ap.proposal(A)
    clients = []
    for n in range(4):
        ap.approver(f"appr{n}")
        clients.append(await ap.signed_in(f"appr{n}"))

    async def one(i: int):
        client, token = clients[i % 4]
        if i % 2 == 0:
            return await approve(client, ids["run_id"], token, ids["digest"])
        return await deny(client, ids["run_id"], token)

    responses = await asyncio.gather(*(one(i) for i in range(20)))

    codes = sorted(r.status_code for r in responses)
    assert codes == [303] + [409] * 19, codes
    outcomes = [d[1] for d in ap.decisions(ids["run_id"])]
    assert outcomes.count("accepted") == 1 and outcomes.count("refused") == 19
    assert len(ap.ledger("decision_accepted")) == 1
    assert {r["reason"] for r in ap.refusals()} == {"already_decided"}
    assert len(ap.refusals()) == 19
    run = ap.run(ids["run_id"])
    assert run["state"] in ("approved", "denied") and run["approval"] == run["state"]


async def test_concurrent_decisions_on_two_runs_do_not_cross(ap):
    first, second = await ap.proposal(A), await ap.proposal(B)
    ap.approver("alice")
    client, token = await ap.signed_in("alice")
    responses = await asyncio.gather(
        approve(client, first["run_id"], token, first["digest"]),
        deny(client, second["run_id"], token))
    assert [r.status_code for r in responses] == [303, 303]
    assert ap.run(first["run_id"])["state"] == "approved"
    assert ap.run(second["run_id"])["state"] == "denied"


# --------------------------------------------------------------------------
# One run per request (ADV-BULK-03, REQ-CISO-032)
# --------------------------------------------------------------------------
async def test_extra_run_fields_never_reach_another_run(ap):
    target, bystander = await ap.proposal(A), await ap.proposal(B)
    ap.approver("alice")
    client, token = await ap.signed_in("alice")

    response = await approve(client, target["run_id"], token, target["digest"],
                             **{"run_id": bystander["run_id"], "ids[]": bystander["run_id"]})
    assert response.status_code == 303
    repeated = await client.post(
        f"/runs/{bystander['run_id']}/deny",
        content=f"csrf_token={token}&run_id={target['run_id']}&run_id={bystander['run_id']}",
        headers={"content-type": "application/x-www-form-urlencoded"})
    as_json = await client.post(
        f"/runs/{bystander['run_id']}/deny",
        content=json.dumps({"csrf_token": token, "ids": [bystander["run_id"]]}),
        headers={"content-type": "application/json"})

    assert repeated.status_code == 403 and as_json.status_code == 403
    assert ap.run(target["run_id"])["state"] == "approved"
    assert ap.run(bystander["run_id"])["state"] == "proposed"
    assert ap.decisions(bystander["run_id"]) == []


async def test_oversized_form_is_rejected_without_effect(ap):
    ids = await ap.proposal(A)
    ap.approver("alice")
    client, token = await ap.signed_in("alice")
    response = await approve(client, ids["run_id"], token, ids["digest"], pad="x" * 9000)
    assert response.status_code == 403
    assert ap.decisions(ids["run_id"]) == [] and ap.run(ids["run_id"])["state"] == "proposed"


# --------------------------------------------------------------------------
# Refusals never move the cooldown clock (W-A47-04)
# --------------------------------------------------------------------------
async def test_refused_attempts_leave_runs_updated_at_unchanged(ap):
    ids = await ap.proposal(A)
    ap.approver("alice")
    ap.operator.create_user("olga", ap.password)
    client, token = await ap.signed_in("alice")
    other, other_token = await ap.signed_in("olga")
    assert (await deny(client, ids["run_id"], token)).status_code == 303
    after_decision = ap.run(ids["run_id"])["updated_at"]

    await approve(client, ids["run_id"], token, ids["digest"])
    await deny(other, ids["run_id"], other_token)
    await approve(client, ids["run_id"], token, "0" * 64)

    assert ap.run(ids["run_id"])["updated_at"] == after_decision
    assert len(ap.refusals()) == 3


# --------------------------------------------------------------------------
# Decision timing stays in database time (4.3)
# --------------------------------------------------------------------------
async def test_decided_at_is_database_time_inside_the_deadline(ap):
    ids = await ap.proposal(A)
    ap.approver("alice")
    client, token = await ap.signed_in("alice")
    assert (await approve(client, ids["run_id"], token, ids["digest"])).status_code == 303
    created, deadline, decided = ap.query(
        "SELECT created_at, deadline, decided_at FROM reflex.approvals WHERE id = %s",
        (ids["approval_id"],))[0]
    assert deadline - created == dt.timedelta(seconds=900)
    assert created <= decided < deadline


# ==========================================================================
# Telegram channel and cross-channel cases (WP-17; QA ADV-TG-01, -06, -10, -13, -16,
# -17; W-A45-05) [REQ-APR-001..004, REQ-APR-006]
# ==========================================================================
@pytest.fixture
async def both(ap, make_machine, make_worker):
    """The page harness plus the real Telegram poller and outbox on the same database."""
    from telegram_support import build as build_telegram

    tg = await build_telegram(make_machine, make_worker, pool_size=12)
    yield ap, tg
    await tg.sub.aclose()


async def _telegram_decision(tg, run_id: str, action: str, from_id: int):
    """One Telegram callback handled in its own transaction (the poller's per-update path),
    so several can race each other and page posts."""
    from reflex.telegram import callbacks, cards

    query = {"id": f"cq-{action}-{from_id}", "data": f"rfx:{action}:{cards.button_ref(run_id)}",
             "from": {"id": from_id}, "message": tg.message_of(run_id)}
    async with tg.worker.pool.connection() as conn, conn.transaction():
        outcome = await callbacks.handle(conn, query, update_id=None,
                                         settings=tg.worker.ctx.settings, test_mode=True,
                                         escalate=tg.rt.queue_mismatch_notice)
    return outcome


@pytest.mark.wp17
async def test_telegram_unknown_user_is_not_approver(both):
    ap, tg = both
    ids = await ap.proposal(A)
    await tg.drain()
    answer = await tg.tap(ids["run_id"], "a", from_id=424242)
    assert answer == "Refused: you are not an approver for this tenant."
    (decision, outcome, reason, channel, _ru, approver, presented, _d, _at), = \
        ap.decisions(ids["run_id"])
    assert (decision, outcome, reason, channel, approver, presented) == (
        "approve", "refused", "not_approver", "telegram", None, "424242")
    (refusal,) = ap.refusals(ids["run_id"])
    assert (refusal["channel"], refusal["presented_identifier"]) == ("telegram", "424242")
    assert ap.run(ids["run_id"])["state"] == "proposed" and len(tg.mock.answers()) == 1


@pytest.mark.wp17
async def test_telegram_other_tenant_and_deactivated_approvers_are_refused(both):
    ap, tg = both
    ids = await ap.proposal(A)
    await tg.drain()
    ap.operator.other_tenant()
    tg.approver(777001, tenant=OTHER_TENANT_ID, name="Other")
    tg.approver(777002, name="Gone", active=False)
    for user in (777001, 777002):
        assert await tg.tap(ids["run_id"], "a", from_id=user) == \
            "Refused: you are not an approver for this tenant."
    assert [r["reason"] for r in ap.refusals()] == ["not_approver", "not_approver"]
    assert ap.run(ids["run_id"])["state"] == "proposed"


@pytest.mark.wp17
async def test_telegram_double_tap_and_crossed_taps_are_already_decided(both):
    ap, tg = both
    first, second = await ap.proposal(A), await ap.proposal(B)
    await tg.drain()
    seen1, seen2 = tg.message_of(first["run_id"]), tg.message_of(second["run_id"])
    assert await tg.tap(first["run_id"], "a", message=seen1) == "Approved. Dispatching."
    assert await tg.tap(first["run_id"], "a", message=seen1) == "Already decided."
    assert await tg.tap(first["run_id"], "d", message=seen1) == "Already decided."
    assert await tg.tap(second["run_id"], "d", message=seen2) == "Denied."
    assert await tg.tap(second["run_id"], "a", message=seen2) == "Already decided."
    assert ap.run(first["run_id"])["state"] == "approved"
    assert ap.run(second["run_id"])["state"] == "denied"
    assert [r["reason"] for r in ap.refusals()] == ["already_decided"] * 3


@pytest.mark.wp17
async def test_telegram_tap_one_second_after_the_deadline_with_the_scheduler_paused(both):
    ap, tg = both
    ids = await ap.proposal(A)
    await tg.drain()
    deadline = ap.query("SELECT deadline FROM reflex.approvals WHERE id = %s",
                        (ids["approval_id"],))[0][0]
    await tg.worker.freeze(deadline + dt.timedelta(seconds=1))
    assert await tg.tap(ids["run_id"], "a") == "Expired: no action taken."
    assert ap.run(ids["run_id"])["approval"] == "pending"  # T4 has not run
    assert [(r["reason"], r["channel"]) for r in ap.refusals()] == [("expired", "telegram")]
    assert tg.mismatch_notices() == []


@pytest.mark.wp17
async def test_telegram_tap_at_deadline_plus_1_s_after_t4_is_expired(both):
    ap, tg = both
    ids, other = await ap.proposal(A), await ap.proposal(B)
    await tg.drain()
    seen, seen_other = tg.message_of(ids["run_id"]), tg.message_of(other["run_id"])
    deadline = ap.query("SELECT max(deadline) FROM reflex.approvals")[0][0]
    await tg.worker.freeze(deadline + dt.timedelta(seconds=1))
    done = await expiry.expire_due_approvals(tg.worker.pool, test_mode=True)
    assert sorted(done.expired) == sorted([ids["run_id"], other["run_id"]])
    # the expiry edit not yet sent: the card Telegram shows is still Reflex's newest text
    assert await tg.tap(ids["run_id"], "a", message=seen) == "Expired: no action taken."
    await tg.drain()
    # the expiry edit sent: the pre-expiry text now goes through rule 3a
    assert await tg.tap(other["run_id"], "d", message=seen_other) == \
        "Expired: no action taken."
    assert [r["reason"] for r in ap.refusals()] == ["expired", "expired"]
    assert tg.mismatch_notices() == []


@pytest.mark.wp17
async def test_approved_before_the_deadline_tapped_after_it_is_already_decided(both):
    ap, tg = both
    ids = await ap.proposal(A)
    await tg.drain()
    seen = tg.message_of(ids["run_id"])
    ap.approver("alice")
    client, token = await ap.signed_in("alice")
    assert (await approve(client, ids["run_id"], token, ids["digest"])).status_code == 303
    deadline = ap.query("SELECT deadline FROM reflex.approvals WHERE id = %s",
                        (ids["approval_id"],))[0][0]
    await tg.worker.freeze(deadline + dt.timedelta(seconds=5))
    assert await tg.tap(ids["run_id"], "a", message=seen) == "Already decided."
    assert [r["reason"] for r in ap.refusals()] == ["already_decided"]


@pytest.mark.wp17
async def test_twenty_concurrent_taps_and_page_posts_accept_exactly_one(both):
    ap, tg = both
    ids = await ap.proposal(A)
    await tg.drain()
    clients = []
    for n in range(2):
        ap.approver(f"cross{n}")
        clients.append(await ap.signed_in(f"cross{n}"))
    telegram_ids = [1000000002] + [880000 + n for n in range(4)]
    for tg_id in telegram_ids[1:]:
        tg.approver(tg_id, name=f"T{tg_id}")

    async def one(i: int):
        if i % 2 == 0:
            outcome = await _telegram_decision(tg, ids["run_id"], "a" if i % 4 == 0 else "d",
                                               telegram_ids[i % 5])
            return outcome.outcome
        client, token = clients[i % 2]
        response = (await approve(client, ids["run_id"], token, ids["digest"]) if i % 4 == 1
                    else await deny(client, ids["run_id"], token))
        return "accepted" if response.status_code == 303 else "refused"

    outcomes = await asyncio.gather(*(one(i) for i in range(20)))
    assert sorted(outcomes) == ["accepted"] + ["refused"] * 19, outcomes
    rows = ap.decisions(ids["run_id"])
    assert [r[1] for r in rows].count("accepted") == 1 and len(rows) == 20
    assert {r[3] for r in rows} == {"reflex", "telegram"}
    assert {r["reason"] for r in ap.refusals()} == {"already_decided"}
    assert len(ap.ledger("decision_accepted")) == 1
    run = ap.run(ids["run_id"])
    assert run["state"] in ("approved", "denied") and run["approval"] == run["state"]


@pytest.mark.wp17
async def test_simultaneous_telegram_and_page_rollback_on_rollback_failed(both):
    from reflex.telegram import callbacks, cards

    ap, tg = both
    run_id = await tg.block_run(GLOBAL_V4[25], "rollback_failed")
    await tg.drain()
    ap.approver("alice")
    client, token = await ap.signed_in("alice")
    query = {"id": "cq-r", "data": f"rfx:r:{cards.button_ref(run_id)}",
             "from": {"id": 1000000002}, "message": tg.message_of(run_id)}

    async def telegram():
        async with tg.worker.pool.connection() as conn, conn.transaction():
            return (await callbacks.handle(conn, query, update_id=None,
                                           settings=tg.worker.ctx.settings, test_mode=True,
                                           escalate=tg.rt.queue_mismatch_notice)).outcome

    async def page():
        response = await client.post(f"/runs/{run_id}/rollback", data={"csrf_token": token})
        return "accepted" if response.status_code == 303 else "refused"

    outcomes = await asyncio.gather(telegram(), page())
    assert sorted(outcomes) == ["accepted", "refused"], outcomes
    assert ap.query("SELECT state, rollback_cycle FROM reflex.runs WHERE id = %s",
                    (run_id,))[0] == ("rollback_pending", 2)
    assert len(ap.ledger("rollback_requested")) == 1
    assert [r["reason"] for r in ap.refusals(run_id)] == ["invalid_state"]
