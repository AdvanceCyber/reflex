"""AT-017: the run state machine (spec 4.2, 3.3 ``runs_guard``) [REQ-DATA-003, REQ-RB-001].

Every illegal state pair is rejected by the database; the legal pairs are
exactly ``reflex.domain.states.LEGAL_PAIRS``; ``dispatched -> dispatch_failed``
with a claimed act nonce is rejected; an unknown state is rejected;
``block_expires_at`` is NOT NULL from ``dispatched`` onward.
"""

from __future__ import annotations

import datetime as dt
import itertools
import re
import secrets

import psycopg
import pytest
from psycopg import sql

from conftest import insert_run
from reflex.constants import (
    RUN_PRE_DISPATCH_STATES,
    RUN_STATES,
    RUN_TERMINAL_STATES,
    TENANT_ZERO_ID,
)
from reflex.domain import states

pytestmark = pytest.mark.at("AT-017")

# The pairs written in spec 3.3 runs_guard, copied independently of the domain module.
SPEC_PAIRS = {
    ("proposed", "approved"), ("proposed", "denied"), ("proposed", "expired"),
    ("approved", "dispatched"), ("approved", "dispatch_blocked"),
    ("dispatched", "active"), ("dispatched", "failed"), ("dispatched", "callback_timeout"),
    ("dispatched", "dispatch_failed"),
    ("callback_timeout", "active"), ("callback_timeout", "failed"),
    ("callback_timeout", "rollback_pending"),
    ("failed", "rollback_pending"), ("active", "rollback_pending"),
    ("rollback_pending", "rollback_dispatched"),
    ("rollback_dispatched", "rolled_back"), ("rollback_dispatched", "rollback_pending"),
    ("rollback_dispatched", "rollback_failed"),
    ("rollback_failed", "rollback_pending"),
}


# --------------------------------------------------------------------------
# Domain table (no database)
# --------------------------------------------------------------------------
def test_domain_table_matches_spec():
    assert states.LEGAL_PAIRS == SPEC_PAIRS
    ids = [t.tid for t in states.TRANSITIONS]
    assert set(ids) == {f"T{n}" for n in range(1, 18)} | {"T3r"}


def test_terminal_states_have_no_way_out():
    for state in RUN_TERMINAL_STATES:
        assert states.targets_from(state) == frozenset(), state
        assert states.is_terminal(state)
    assert states.is_terminal("failed", [])
    assert not states.is_terminal("failed", ["013"])
    assert states.targets_from("failed") == {"rollback_pending"}
    assert not states.is_terminal("rollback_failed")


def test_require_transition_and_lookup():
    states.require_transition("proposed", "approved")
    with pytest.raises(states.IllegalTransition, match="illegal_transition active->proposed"):
        states.require_transition("active", "proposed")
    with pytest.raises(states.UnknownState):
        states.require_transition("proposed", "bogus")
    with pytest.raises(states.UnknownState):
        states.is_legal("bogus", "approved")
    assert [t.tid for t in states.transitions_for(None, "proposed")] == ["T1"]
    assert [t.tid for t in states.transitions_for("proposed", "denied")] == ["T3", "T3r"]
    assert [t.tid for t in states.transitions_for("callback_timeout", "rollback_pending")] == [
        "T12"
    ]
    with pytest.raises(states.IllegalTransition):
        states.transitions_for(None, "approved")
    with pytest.raises(states.IllegalTransition):
        states.transitions_for("denied", "approved")


def test_block_deadline_states():
    assert states.BLOCK_DEADLINE_STATES == set(RUN_STATES) - set(RUN_PRE_DISPATCH_STATES)
    assert "dispatched" in states.BLOCK_DEADLINE_STATES
    assert "approved" not in states.BLOCK_DEADLINE_STATES


# --------------------------------------------------------------------------
# Database backstop (runs_guard, DDL CHECKs) as reflex_app
# --------------------------------------------------------------------------
def _ip(i: int) -> str:
    return f"203.0.{i // 250}.{i % 250 + 1}"


def test_trigger_source_lists_exactly_the_domain_pairs(db):
    with db.connect("super") as conn:
        source = conn.execute(
            "SELECT pg_get_functiondef('reflex.runs_guard()'::regprocedure)"
        ).fetchone()[0]
    block = source.split("IN (", 1)[1].split(" THEN", 1)[0]
    pairs = set(re.findall(r"\('([a-z_]+)','([a-z_]+)'\)", block))
    assert pairs == states.LEGAL_PAIRS


def test_every_state_pair_against_the_database(db):
    """All 182 (from, to) pairs with from != to: legal ones pass, every other one fails."""
    results: dict[tuple[str, str], bool] = {}
    with db.connect("app", autocommit=False) as conn:
        for i, (frm, to) in enumerate(itertools.permutations(RUN_STATES, 2)):
            run_id = insert_run(conn, frm, srcip=_ip(i))
            try:
                with conn.transaction():
                    conn.execute("UPDATE reflex.runs SET state = %s WHERE id = %s", (to, run_id))
                results[(frm, to)] = True
            except psycopg.errors.RaiseException as exc:
                assert f"illegal_transition {frm}->{to}" in str(exc)
                results[(frm, to)] = False
        conn.rollback()
    assert len(results) == 14 * 13
    assert {pair for pair, ok in results.items() if ok} == states.LEGAL_PAIRS


def test_same_state_update_is_not_a_transition(db):
    with db.connect("app") as conn:
        run_id = insert_run(conn, "active", srcip=_ip(900))
        conn.execute("UPDATE reflex.runs SET state = 'active', wazuh_http_status = 200"
                     " WHERE id = %s", (run_id,))


def _add_act_nonce(conn, run_id: str, *, claim_outcome: str | None) -> None:
    now = dt.datetime.now(dt.UTC)
    jti = secrets.token_urlsafe(24)
    nonce_id = conn.execute(
        "INSERT INTO reflex.nonces (tenant_id, run_id, purpose, jti, claims_json, issued_at,"
        " expires_at) VALUES (%s, %s, 'act', %s, '{}', %s, %s) RETURNING id",
        (TENANT_ZERO_ID, run_id, jti, now, now + dt.timedelta(seconds=120)),
    ).fetchone()[0]
    if claim_outcome is not None:
        conn.execute(
            "INSERT INTO reflex.nonce_claims (tenant_id, nonce_id, dispatch_jti, claim_jti,"
            " run_id, purpose, outcome, refusal_reason) VALUES (%s, %s, %s, %s, %s, 'act', %s, %s)",
            (TENANT_ZERO_ID, nonce_id, jti, "claim:" + jti, run_id, claim_outcome,
             None if claim_outcome == "accepted" else "duplicate"),
        )


def test_dispatch_failed_rejected_after_an_accepted_claim(db):
    with db.connect("app") as conn:
        claimed = insert_run(conn, "dispatched", srcip=_ip(901))
        _add_act_nonce(conn, claimed, claim_outcome="accepted")
        with pytest.raises(psycopg.errors.RaiseException, match="claimed_run_cannot_fail_dispatch"):
            conn.execute("UPDATE reflex.runs SET state = 'dispatch_failed' WHERE id = %s",
                         (claimed,))
        # A refused claim, or no claim, leaves T10 open.
        refused = insert_run(conn, "dispatched", srcip=_ip(902))
        _add_act_nonce(conn, refused, claim_outcome="refused")
        unclaimed = insert_run(conn, "dispatched", srcip=_ip(903))
        _add_act_nonce(conn, unclaimed, claim_outcome=None)
        for run_id in (refused, unclaimed):
            conn.execute("UPDATE reflex.runs SET state = 'dispatch_failed' WHERE id = %s",
                         (run_id,))
        assert conn.execute(
            "SELECT state FROM reflex.runs WHERE id = %s", (claimed,)
        ).fetchone() == ("dispatched",)


def test_failed_without_affected_agents_cannot_roll_back(db):
    with db.connect("app") as conn:
        run_id = insert_run(conn, "failed", srcip=_ip(904), affected_agents=())
        with pytest.raises(psycopg.errors.RaiseException,
                           match="failed_run_without_affected_agents"):
            conn.execute("UPDATE reflex.runs SET state = 'rollback_pending' WHERE id = %s",
                         (run_id,))


def test_unknown_state_rejected(db):
    with db.connect("app") as conn:
        with pytest.raises(psycopg.errors.CheckViolation):
            insert_run(conn, "bogus", srcip=_ip(905))
        run_id = insert_run(conn, "proposed", srcip=_ip(906))
        # runs_guard (BEFORE UPDATE) refuses it first; the CHECK is the second line.
        with pytest.raises((psycopg.errors.RaiseException, psycopg.errors.CheckViolation)):
            conn.execute("UPDATE reflex.runs SET state = 'Approved' WHERE id = %s", (run_id,))
        assert conn.execute("SELECT state FROM reflex.runs WHERE id = %s",
                            (run_id,)).fetchone() == ("proposed",)


@pytest.mark.parametrize("state", RUN_STATES)
def test_block_expires_at_required_from_dispatched_onward(db, state):
    with db.connect("app") as conn:
        if state in states.BLOCK_DEADLINE_STATES:
            for column in ("block_expires_at", "rollback_key_id"):
                with pytest.raises(psycopg.errors.CheckViolation):
                    insert_run(conn, state, srcip=_ip(907), **{column: None})
        else:
            insert_run(conn, state, srcip=_ip(907), block_expires_at=None, rollback_key_id=None)


def test_dispatch_without_block_deadline_rejected(db):
    with db.connect("app") as conn:
        run_id = insert_run(conn, "approved", srcip=_ip(908), block_expires_at=None,
                            rollback_key_id=None)
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute("UPDATE reflex.runs SET state = 'dispatched', rollback_key_id = 'k1'"
                         " WHERE id = %s", (run_id,))
        conn.execute(
            "UPDATE reflex.runs SET state = 'dispatched', rollback_key_id = 'k1',"
            " block_expires_at = now() + interval '3600 seconds', dispatched_at = now()"
            " WHERE id = %s", (run_id,))


def test_rollback_pending_requires_next_attempt(db):
    with db.connect("app") as conn:
        run_id = insert_run(conn, "active", srcip=_ip(909), rollback_next_attempt_at=None)
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute("UPDATE reflex.runs SET state = 'rollback_pending' WHERE id = %s",
                         (run_id,))


@pytest.mark.parametrize(
    "assignment",
    [
        "action = '{\"srcip\": \"192.0.2.1\"}'::jsonb",
        "action_digest = decode(repeat('11', 32), 'hex')",
        "srcip = '192.0.2.1'",
        "agent_id = '014'",
        "tenant_id = gen_random_uuid()",
        "rollback_key_id = 'k2'",
    ],
)
def test_run_snapshot_is_immutable(db, assignment):
    with db.connect("app") as conn:
        run_id = insert_run(conn, "proposed", srcip=_ip(910))
        with pytest.raises(psycopg.errors.RaiseException, match="run_snapshot_immutable"):
            conn.execute(
                sql.SQL("UPDATE reflex.runs SET {} WHERE id = %s").format(sql.SQL(assignment)),
                (run_id,),
            )


def test_rollback_cycle_changes_only_on_t13(db):
    with db.connect("app") as conn:
        run_id = insert_run(conn, "rollback_failed", srcip=_ip(911), rollback_attempts=6)
        with pytest.raises(psycopg.errors.RaiseException,
                           match="rollback_cycle_change_not_allowed"):
            conn.execute("UPDATE reflex.runs SET rollback_cycle = 2 WHERE id = %s", (run_id,))
        with pytest.raises(psycopg.errors.RaiseException,
                           match="rollback_cycle_change_not_allowed"):
            conn.execute("UPDATE reflex.runs SET state = 'rollback_pending', rollback_cycle = 3"
                         " WHERE id = %s", (run_id,))
        conn.execute(
            "UPDATE reflex.runs SET state = 'rollback_pending',"
            " rollback_cycle = rollback_cycle + 1,"
            " rollback_attempts = 0, rollback_next_attempt_at = now() WHERE id = %s", (run_id,))
        assert conn.execute("SELECT state, rollback_cycle FROM reflex.runs WHERE id = %s",
                            (run_id,)).fetchone() == ("rollback_pending", 2)
        other = insert_run(conn, "active", srcip=_ip(912))
        with pytest.raises(psycopg.errors.RaiseException,
                           match="rollback_cycle_change_not_allowed"):
            conn.execute("UPDATE reflex.runs SET state = 'rollback_pending',"
                         " rollback_cycle = rollback_cycle + 1 WHERE id = %s", (other,))


def test_runs_cannot_be_deleted(db):
    with db.connect("app") as conn:
        run_id = insert_run(conn, "denied", srcip=_ip(913))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("DELETE FROM reflex.runs WHERE id = %s", (run_id,))
    with db.connect("owner") as conn:
        with pytest.raises(psycopg.errors.RaiseException, match="runs: DELETE is not allowed"):
            conn.execute("DELETE FROM reflex.runs WHERE id = %s", (run_id,))


def test_update_sets_updated_at(db):
    with db.connect("app") as conn:
        run_id = insert_run(conn, "proposed", srcip=_ip(914), updated_at="2000-01-01T00:00:00Z")
        conn.execute("UPDATE reflex.runs SET state = 'approved' WHERE id = %s", (run_id,))
        updated = conn.execute("SELECT updated_at FROM reflex.runs WHERE id = %s",
                               (run_id,)).fetchone()[0]
    assert updated.year > 2000
