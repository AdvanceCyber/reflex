"""Watchdog button presses inside Reflex: MAC, chat, approver, replay (erratum E-04)."""

from __future__ import annotations

import pytest

from reflex.constants import TENANT_ZERO_ID
from reflex.ledger.verify import verify_chain
from reflex.watchdog import callbacks, sync, tokens
from reflex.watchdog.spool import new_event
from watchdog_support import CHAT_ID, make_ring

APPROVER_TG = 555000111


@pytest.fixture
def setup(db):
    with db.connect("super") as conn:
        approver_id = str(conn.execute(
            "INSERT INTO reflex.approvers (tenant_id, telegram_user_id, display_name,"
            " attest_2sv_at, attest_2sv_note) VALUES (%s, %s, 'Alex', now(), 'test')"
            " RETURNING id", (TENANT_ZERO_ID, APPROVER_TG)).fetchone()[0])
    ring = make_ring("k1")
    ref = tokens.new_alert_ref()
    with db.connect("app") as conn:
        sync.flush(conn, [new_event("watchdog_alert_sent", {
            "check_id": cid, "alert_ref": ref, "kind": "alert", "consecutive_failures": 2,
            "detail": "down", "delivered": 1}) for cid in ("netfilter", "mesh-wt0")])
    return db, ring, ref, approver_id


def _query(data, *, user=APPROVER_TG, chat=CHAT_ID):
    return {"id": "1", "data": data, "from": {"id": user}, "message": {"chat": {"id": chat}}}


def _presses(conn):
    return conn.execute(
        "SELECT actor_type, actor_id, payload FROM reflex.ledger"
        " WHERE event_type = 'watchdog_button_pressed' ORDER BY seq").fetchall()


def test_accepted_press_is_ledgered_once_then_replay(setup):
    db, ring, ref, approver_id = setup
    data = tokens.build(ring, "recheck", ref, CHAT_ID)
    with db.connect("app") as conn:
        res = callbacks.handle(conn, _query(data), approval_chat_id=CHAT_ID, ring=ring)
        assert res == callbacks.CallbackResult(
            "Re-check requested for mesh-wt0, netfilter. The watchdog runs it within a minute "
            "and resolves only what passes.", "accepted", True)
        again = callbacks.handle(conn, _query(data), approval_chat_id=CHAT_ID, ring=ring)
        assert again == callbacks.CallbackResult(callbacks.TEXT_REPLAY, "replay", False)
        rows = _presses(conn)
        assert len(rows) == 1
        actor_type, actor_id, payload = rows[0]
        assert (actor_type, actor_id) == ("approver", f"approver:{approver_id}")
        assert payload == {"event_id": callbacks.press_event_id(ref, "recheck"),
                           "alert_ref": ref, "action": "recheck", "outcome": "accepted",
                           "check_id": "mesh-wt0,netfilter",
                           "presented_identifier": str(APPROVER_TG)}
        snooze = callbacks.handle(conn, _query(tokens.build(ring, "snooze", ref, CHAT_ID)),
                                  approval_chat_id=CHAT_ID, ring=ring)
        assert snooze.outcome == "accepted" and "Snooze requested" in snooze.text
        assert len(_presses(conn)) == 2
        assert verify_chain(conn).ok


def test_wrong_chat_is_refused_and_ledgered(setup):
    db, ring, ref, _ = setup
    data = tokens.build(ring, "recheck", ref, CHAT_ID)
    with db.connect("app") as conn:
        res = callbacks.handle(conn, _query(data, chat=-100123), approval_chat_id=CHAT_ID,
                               ring=ring)
        assert (res.text, res.outcome, res.ledgered) == (
            callbacks.TEXT_WRONG_CHAT, "refused:wrong_chat", True)
        (actor_type, actor_id, payload), = _presses(conn)
        assert (actor_type, actor_id) == ("system", "system:watchdog_callback")
        assert payload["outcome"] == "refused:wrong_chat"
        assert sync.requests_after(conn, 0)[0] == []


def test_non_approver_is_refused(setup):
    db, ring, ref, _ = setup
    data = tokens.build(ring, "snooze", ref, CHAT_ID)
    with db.connect("app") as conn:
        res = callbacks.handle(conn, _query(data, user=999), approval_chat_id=CHAT_ID, ring=ring)
        assert (res.outcome, res.ledgered) == ("refused:not_approver", True)
        assert _presses(conn)[0][2]["presented_identifier"] == "999"
        # A deactivated approver is refused as well.
    with db.connect("super") as conn:
        conn.execute("UPDATE reflex.approvers SET active = false, deactivated_at = now()")
    with db.connect("app") as conn:
        res = callbacks.handle(conn, _query(data), approval_chat_id=CHAT_ID, ring=ring)
        assert res.outcome == "refused:not_approver"


def test_invalid_mac_wrong_key_and_malformed_write_nothing(setup):
    db, ring, ref, _ = setup
    good = tokens.build(ring, "recheck", ref, CHAT_ID)
    other_key = tokens.build(make_ring("k1"), "recheck", ref, CHAT_ID)
    other_chat = tokens.build(ring, "recheck", ref, CHAT_ID + 1)
    tampered = good[:-1] + ("A" if good[-1] != "A" else "B")
    with db.connect("app") as conn:
        before = conn.execute("SELECT count(*) FROM reflex.ledger").fetchone()[0]
        for data in (other_key, other_chat, tampered):
            res = callbacks.handle(conn, _query(data), approval_chat_id=CHAT_ID, ring=ring)
            assert res == callbacks.CallbackResult(callbacks.TEXT_INVALID, "invalid", False)
        for data in ("wd1:x", "rfx:abc", None, 5, "wd1:r:" + ref):
            res = callbacks.handle(conn, _query(data), approval_chat_id=CHAT_ID, ring=ring)
            assert res == callbacks.CallbackResult(callbacks.TEXT_MALFORMED, "malformed", False)
        assert conn.execute("SELECT count(*) FROM reflex.ledger").fetchone()[0] == before


def test_unknown_alert_ref_still_accepts_with_no_checks(setup):
    db, ring, _, _ = setup
    ref = tokens.new_alert_ref()
    with db.connect("app") as conn:
        res = callbacks.handle(conn, _query(tokens.build(ring, "recheck", ref, CHAT_ID)),
                               approval_chat_id=CHAT_ID, ring=ring)
        assert res.outcome == "accepted" and res.text.startswith("Re-check requested.")
        assert _presses(conn)[0][2]["check_id"] == ""


def test_router_predicate():
    assert callbacks.is_watchdog_callback("wd1:r:x")
    assert not callbacks.is_watchdog_callback("rfx:a:b")
    assert not callbacks.is_watchdog_callback(None)
