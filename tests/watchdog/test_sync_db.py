"""``reflex watchdog sync``: idempotent spool flush, press hand-back, migration 0003 (E-04)."""

from __future__ import annotations

import json

import psycopg
import pytest

from reflex.constants import EV_WATCHDOG_ALERT_SENT, EV_WATCHDOG_RESOLVED, TENANT_ZERO_ID
from reflex.ledger.verify import verify_chain
from reflex.watchdog import callbacks, sync, tokens
from reflex.watchdog.spool import new_event
from watchdog_support import CHAT_ID, make_ring


def _alert(check_id: str = "netfilter", ref: str = "AAAAAAAAAAAAAAAA") -> dict:
    return new_event(EV_WATCHDOG_ALERT_SENT, {
        "check_id": check_id, "alert_ref": ref, "kind": "alert", "consecutive_failures": 2,
        "detail": "reflex-netfilter.sh check exit 1: rule missing", "delivered": 1})


def _resolved(ref: str = "AAAAAAAAAAAAAAAA") -> dict:
    return new_event(EV_WATCHDOG_RESOLVED, {"check_id": "netfilter", "alert_ref": ref,
                                            "how": "auto", "down_s": 120, "delivered": 1})


def _count(conn, event_type: str) -> int:
    return conn.execute("SELECT count(*) FROM reflex.ledger WHERE event_type = %s",
                        (event_type,)).fetchone()[0]


def test_flush_twice_writes_once(db):
    records = [_alert(), _resolved()]
    with db.connect("app") as conn:
        first = sync.flush(conn, records)
        assert sorted(first.appended) == sorted(r["event_id"] for r in records)
        assert first.present == [] and first.rejected == []
        second = sync.flush(conn, records + records)
        assert second.appended == [] and sorted(second.present) == sorted(first.appended)
        assert _count(conn, EV_WATCHDOG_ALERT_SENT) == 1
        assert _count(conn, EV_WATCHDOG_RESOLVED) == 1
        row = conn.execute(
            "SELECT tenant_id, actor_type, actor_id, payload FROM reflex.ledger"
            " WHERE event_type = %s", (EV_WATCHDOG_ALERT_SENT,)).fetchone()
        assert (str(row[0]), row[1], row[2]) == (TENANT_ZERO_ID, "system", "system:watchdog")
        assert row[3]["event_id"] == records[0]["event_id"] and row[3]["delivered"] == 1
        assert verify_chain(conn).ok


def test_invalid_records_are_rejected_and_the_rest_written(db):
    good = _alert()
    forged = new_event("watchdog_button_pressed", {
        "alert_ref": "AAAAAAAAAAAAAAAA", "action": "recheck", "outcome": "accepted",
        "check_id": "netfilter", "presented_identifier": str(CHAT_ID)})
    mismatched = _alert()
    mismatched["payload"]["event_id"] = "00000000-0000-4000-8000-000000000001"
    bad_check = _alert(check_id="Bad Id!")
    secret_field = _alert()
    secret_field["payload"]["token"] = "x"
    not_uuid = {**_alert(), "event_id": "nope"}
    with db.connect("app") as conn:
        report = sync.flush(conn, [good, forged, mismatched, bad_check, secret_field, not_uuid,
                                   "junk"])
        assert report.appended == [good["event_id"]]
        errors = {r["event_id"]: r["error"] for r in report.rejected}
        assert "not a host watchdog event" in errors[forged["event_id"]]
        assert "must equal event_id" in errors[mismatched["event_id"]]
        assert bad_check["event_id"] in errors and secret_field["event_id"] in errors
        assert "not a UUID" in errors["nope"] and "None" in errors
        assert _count(conn, "watchdog_button_pressed") == 0


def test_unique_index_backstops_a_duplicate_event_id(db):
    record = _alert()
    with db.connect("app") as conn:
        sync.flush(conn, [record])
    with db.connect("super") as conn:
        cols = [r[0] for r in conn.execute(
            "SELECT column_name FROM information_schema.columns WHERE table_schema = 'reflex'"
            " AND table_name = 'ledger' ORDER BY ordinal_position").fetchall()]
        fresh = {"seq": "(SELECT max(seq) + 1 FROM reflex.ledger)",
                 "hash": "sha256(gen_random_uuid()::text::bytea)"}
        select = ", ".join(fresh.get(c, c) for c in cols)
        # Triggers off (superuser only) so the chain guard cannot mask the index under test.
        conn.execute("SET session_replication_role = replica")
        with pytest.raises(psycopg.errors.UniqueViolation) as info:
            conn.execute(f"INSERT INTO reflex.ledger ({', '.join(cols)}) SELECT {select}"
                         " FROM reflex.ledger WHERE payload->>'event_id' = %s",
                         (record["event_id"],))
        assert "ledger_watchdog_event_id_uq" in str(info.value)


def test_requests_after_returns_accepted_presses_only(db):
    ring = make_ring()
    ref = tokens.new_alert_ref()
    with db.connect("super") as conn:
        conn.execute(
            "INSERT INTO reflex.approvers (tenant_id, telegram_user_id, display_name,"
            " attest_2sv_at, attest_2sv_note) VALUES (%s, %s, 'Alex', now(), 'test')",
            (TENANT_ZERO_ID, CHAT_ID))
    with db.connect("app") as conn:
        sync.flush(conn, [_alert(ref=ref)])
        none, head = sync.requests_after(conn, -1)
        assert none == [] and head >= 1
        for chat in (CHAT_ID + 5, CHAT_ID):     # one refused (wrong chat), one accepted
            q = {"data": tokens.build(ring, "snooze", ref, CHAT_ID),
                 "from": {"id": CHAT_ID}, "message": {"chat": {"id": chat}}}
            callbacks.handle(conn, q, approval_chat_id=CHAT_ID, ring=ring)
        requests, new_head = sync.requests_after(conn, head)
        assert new_head == head + 2
        assert len(requests) == 1
        req = requests[0]
        assert (req["seq"], req["alert_ref"], req["action"]) == (new_head, ref, "snooze")
        assert req["actor_id"].startswith("approver:") and req["occurred_at"].endswith("Z")
        assert sync.requests_after(conn, new_head)[0] == []


def test_cli_watchdog_sync_end_to_end(cli):
    records = [_alert(), _resolved()]
    stdin = "".join(json.dumps(r) + "\n" for r in records)
    first = cli("watchdog", "sync", "--after-seq", "-1", stdin=stdin)
    assert first.code == 0, first.err
    doc = first.json()
    assert sorted(doc["appended"]) == sorted(r["event_id"] for r in records)
    assert doc["requests"] == [] and doc["head_seq"] >= 2
    assert "\n" not in first.out.strip()
    again = cli("watchdog", "sync", "--after-seq", str(doc["head_seq"]), stdin=stdin)
    assert again.code == 0 and again.json()["appended"] == []
    assert sorted(again.json()["present"]) == sorted(doc["appended"])
    assert again.json()["head_seq"] == doc["head_seq"]
    assert cli.ledger_count() == doc["head_seq"]
    assert cli.config_changes() == []


def test_cli_watchdog_sync_bad_input(cli):
    bad = cli("watchdog", "sync", "--after-seq", "-1", stdin="{not json\n")
    assert bad.code == 65 and bad.error()["error"] == "invalid_json"
    assert cli("watchdog", "sync", "--after-seq", "-2", stdin="").code != 0
    empty = cli("watchdog", "sync", "--after-seq", "-1", stdin="")
    assert empty.code == 0 and empty.json()["appended"] == []
