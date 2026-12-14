"""AT-015: verify finds the first break after a superuser tamper (spec 3.7) [REQ-LED-006].

A database superuser with triggers disabled (``session_replication_role =
replica``) alters entry 7: verify reports ``ok:false``, ``first_break_seq:7``
and exit code 1; an untouched chain gives exit code 0. The ADV-IF-02
variants (only ``hash``, only ``canonical``, only ``prev_hash``, a deleted
row, a forged row, two swapped rows) are each detected at the right seq, and
the anchors check (REQ-CISO-022) catches a consistent rewrite that the chain
alone cannot. The "second verify request within 10 minutes gives 429" clause
of AT-015 belongs to the operator verify API (spec 5.11) and is tested there.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import re

import psycopg
import pytest
import samples

from reflex.constants import LEDGER_EVENTS
from reflex.ledger.anchor import Anchor
from reflex.ledger.append import append_events
from reflex.ledger.canonical import canonicalise, entry_hash
from reflex.ledger.verify import (
    EXIT_BROKEN,
    EXIT_INTACT,
    VerifyBusy,
    VerifyResult,
    exit_code,
    record_last_verify,
    verify_chain,
    verify_chain_async,
)

pytestmark = pytest.mark.at("AT-015")

ENTRIES = 20


@pytest.fixture
def chain(db):
    events = [samples.event(LEDGER_EVENTS[i % len(LEDGER_EVENTS)]) for i in range(ENTRIES)]
    with db.connect("app") as conn, conn.transaction():
        result = append_events(conn, events)
    return db, {e.seq: e.hash for e in result.entries}


def _tamper(db, *statements: str, params: tuple = ()) -> None:
    with db.connect("super") as conn:
        conn.execute("SET session_replication_role = replica")
        for statement in statements:
            conn.execute(statement, params if "%s" in statement else ())


def _verify(db, **kwargs) -> VerifyResult:
    with db.connect("app") as conn:
        return verify_chain(conn, **kwargs)


def test_untouched_chain_exits_zero(chain):
    db, hashes = chain
    result = _verify(db)
    assert result.to_json() == {"ok": True, "entries_checked": ENTRIES, "head_seq": ENTRIES,
                                "first_break_seq": None, "expected_hash": None,
                                "actual_hash": None}
    assert exit_code(result) == EXIT_INTACT == 0


def test_superuser_payload_tamper_at_7(chain):
    db, hashes = chain
    _tamper(db, "UPDATE reflex.ledger SET payload = payload || '{\"tampered\": \"1\"}'"
                " WHERE seq = 7")
    result = _verify(db)
    assert result.ok is False
    assert result.first_break_seq == 7
    assert result.entries_checked == 6
    assert result.actual_hash == hashes[7].hex()
    assert result.expected_hash is not None and result.expected_hash != result.actual_hash
    assert result.reason == "column:payload"
    assert exit_code(result) == EXIT_BROKEN == 1
    printed = json.dumps(result.to_json())
    assert set(json.loads(printed)) == {"ok", "entries_checked", "head_seq", "first_break_seq",
                                        "expected_hash", "actual_hash"}


def test_only_hash_changed(chain):
    db, hashes = chain
    _tamper(db, "UPDATE reflex.ledger SET hash = %s WHERE seq = 7", params=(b"\x01" * 32,))
    result = _verify(db)
    assert (result.first_break_seq, result.reason) == (7, "hash")
    assert result.expected_hash == hashes[7].hex()
    assert result.actual_hash == "01" * 32


def test_only_canonical_changed(chain):
    db, _ = chain
    _tamper(db, "UPDATE reflex.ledger SET canonical = replace(canonical, '\"seq\":7', '\"seq\":7 ')"
                " WHERE seq = 7")
    result = _verify(db)
    assert (result.first_break_seq, result.reason) == (7, "hash")


def test_only_prev_hash_changed(chain):
    db, hashes = chain
    _tamper(db, "UPDATE reflex.ledger SET prev_hash = %s WHERE seq = 7", params=(b"\x02" * 32,))
    result = _verify(db)
    assert (result.first_break_seq, result.reason) == (7, "prev_hash")
    assert result.expected_hash == hashes[6].hex()
    assert result.actual_hash == "02" * 32


def test_deleted_row(chain):
    db, _ = chain
    _tamper(db, "DELETE FROM reflex.ledger WHERE seq = 7")
    result = _verify(db)
    assert (result.first_break_seq, result.reason) == (7, "seq_gap")


def test_forged_row_beyond_the_head(chain):
    db, hashes = chain
    forged = {"actor": {"id": "cli:forger", "type": "cli"}, "event_type": "config_changed",
              "occurred_at": "2026-12-13T09:41:07.123456Z",
              "payload": {"setting": "x", "old": "0", "new": "1", "note": "forged"},
              "prev_hash": hashes[ENTRIES].hex(), "seq": ENTRIES + 1, "subject": {},
              "tenant_id": "7e1a0000-0000-4000-8000-000000000000"}
    canonical = canonicalise(forged)
    digest = entry_hash(hashes[ENTRIES], canonical)
    _tamper(db,
            "INSERT INTO reflex.ledger (seq, occurred_at, tenant_id, event_type, actor_type,"
            " actor_id, subject, payload, canonical, prev_hash, hash) VALUES (%s, %s, %s,"
            " 'config_changed', 'cli', 'cli:forger', '{}'::jsonb, %s::jsonb, %s, %s, %s)",
            params=(ENTRIES + 1, forged["occurred_at"], forged["tenant_id"],
                    json.dumps(forged["payload"]), canonical, hashes[ENTRIES], digest))
    result = _verify(db)
    assert (result.first_break_seq, result.reason) == (ENTRIES + 1, "beyond_head")
    assert result.actual_hash == digest.hex()


def test_swapped_rows(chain):
    db, hashes = chain
    cols = ["occurred_at", "tenant_id", "event_type", "actor_type", "actor_id", "subject",
            "payload", "canonical", "prev_hash"]
    sets = ", ".join(f"{c} = o.{c}" for c in cols)
    # ledger.hash is UNIQUE (checked per row), so the hashes move in three steps.
    _tamper(db,
            f"UPDATE reflex.ledger l SET {sets} FROM reflex.ledger o"
            " WHERE (l.seq, o.seq) IN ((7, 8), (8, 7))",
            "UPDATE reflex.ledger SET hash = %s WHERE seq = 7", params=(b"\xee" * 32,))
    _tamper(db, "UPDATE reflex.ledger SET hash = %s WHERE seq = 8", params=(hashes[7],))
    _tamper(db, "UPDATE reflex.ledger SET hash = %s WHERE seq = 7", params=(hashes[8],))
    with db.connect("super") as conn:
        assert bytes(conn.execute("SELECT hash FROM reflex.ledger WHERE seq = 7")
                     .fetchone()[0]) == hashes[8]
    result = _verify(db)
    assert result.first_break_seq == 7
    assert result.reason == "prev_hash"


def test_tail_rows_removed_with_head_left_alone(chain):
    db, hashes = chain
    _tamper(db, "DELETE FROM reflex.ledger WHERE seq > 18")
    result = _verify(db)
    assert (result.first_break_seq, result.reason) == (19, "head_ahead")
    assert result.expected_hash == hashes[ENTRIES].hex()


def test_head_hash_rewritten(chain):
    db, hashes = chain
    _tamper(db, "UPDATE reflex.ledger_head SET hash = %s", params=(b"\x03" * 32,))
    result = _verify(db)
    assert (result.first_break_seq, result.reason) == (ENTRIES, "head_hash")
    assert (result.expected_hash, result.actual_hash) == (hashes[ENTRIES].hex(), "03" * 32)


@pytest.mark.parametrize("batch_size", [1, 3, 5, 6, 7, 20, 21])
def test_batches_find_the_same_break(chain, batch_size):
    db, _ = chain
    assert _verify(db, batch_size=batch_size).ok
    _tamper(db, "UPDATE reflex.ledger SET hash = %s WHERE seq = 7", params=(b"\x01" * 32,))
    assert _verify(db, batch_size=batch_size).first_break_seq == 7


# --------------------------------------------------------------------------
# Anchors (REQ-CISO-022)
# --------------------------------------------------------------------------
def _anchor(seq: int, digest: bytes) -> Anchor:
    return Anchor(seq, digest, "2026-12-13T03:05:00.000000Z")


def test_matching_anchors_pass(chain):
    db, hashes = chain
    anchors = [_anchor(0, bytes(32)), _anchor(5, hashes[5]), _anchor(ENTRIES, hashes[ENTRIES])]
    assert _verify(db, anchors=anchors).ok


def _rewrite_consistently_from(db, start: int) -> None:
    """A superuser alters entry ``start`` and re-chains every later entry and the head."""
    with db.connect("super") as conn:
        conn.execute("SET session_replication_role = replica")
        rows = conn.execute(
            "SELECT seq, canonical, prev_hash FROM reflex.ledger WHERE seq >= %s ORDER BY seq",
            (start,)).fetchall()
        prev = None
        for seq, canonical, prev_hash in rows:
            obj = json.loads(canonical)
            if seq == start:
                obj["actor"]["id"] = "cli:rewritten"
            if prev is not None:
                obj["prev_hash"] = prev.hex()
            text = canonicalise(obj)
            digest = entry_hash(prev if prev is not None else bytes(prev_hash), text)
            conn.execute(
                "UPDATE reflex.ledger SET canonical = %s, actor_id = %s, prev_hash = %s,"
                " hash = %s WHERE seq = %s",
                (text, obj["actor"]["id"], bytes.fromhex(obj["prev_hash"]), digest, seq))
            prev = digest
        conn.execute("UPDATE reflex.ledger_head SET hash = %s", (prev,))


def test_consistent_rewrite_passes_the_chain_but_not_the_anchors(chain):
    db, hashes = chain
    _rewrite_consistently_from(db, 7)
    assert _verify(db).ok  # the chain alone cannot see it
    anchors = [_anchor(5, hashes[5]), _anchor(10, hashes[10]), _anchor(15, hashes[15])]
    result = _verify(db, anchors=anchors)
    assert (result.first_break_seq, result.reason) == (10, "anchor_mismatch")
    assert result.expected_hash == hashes[10].hex()
    assert exit_code(result) == 1


def test_anchor_beyond_a_truncated_tail(chain):
    db, hashes = chain
    _tamper(db, "DELETE FROM reflex.ledger WHERE seq > 18",
            "UPDATE reflex.ledger_head SET seq = 18, hash = %s", params=(hashes[18],))
    assert _verify(db).ok
    result = _verify(db, anchors=[_anchor(ENTRIES, hashes[ENTRIES])])
    assert (result.first_break_seq, result.reason) == (19, "anchor_beyond_tail")


def test_genesis_anchor_must_be_zero(db):
    result = _verify(db, anchors=[_anchor(0, b"\x05" * 32)])
    assert (result.ok, result.first_break_seq) == (False, 0)
    assert _verify(db, anchors=[_anchor(0, bytes(32))]).ok


# --------------------------------------------------------------------------
# Caching, connection state, asyncio
# --------------------------------------------------------------------------
def test_record_last_verify(chain):
    db, _ = chain
    with db.connect("app") as conn:
        result = verify_chain(conn)
        with conn.transaction():
            value = record_last_verify(conn, result, trigger="cli", updated_by="cli:ledger verify")
        stored, updated_by = conn.execute(
            "SELECT value, updated_by FROM reflex.settings"
            " WHERE tenant_id IS NULL AND key = 'last_verify'").fetchone()
    assert stored == value
    assert stored["ok"] is True and stored["trigger"] == "cli"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z", stored["verified_at"])
    assert updated_by == "cli:ledger verify"
    # A second run overwrites the same row.
    with db.connect("app") as conn:
        record_last_verify(conn, result, trigger="daily", updated_by="system:daily")
        rows = conn.execute("SELECT value->>'trigger' FROM reflex.settings"
                            " WHERE key = 'last_verify'").fetchall()
    assert rows == [("daily",)]


def test_record_last_verify_refuses_unknown_trigger(db):
    with db.connect("app") as conn, pytest.raises(ValueError):
        record_last_verify(conn, VerifyResult(True, 0, 0, None, None, None),
                           trigger="manual", updated_by="x")


def test_verify_needs_an_idle_connection(db):
    with db.connect("app") as conn, conn.transaction(), pytest.raises(VerifyBusy):
        verify_chain(conn)


def test_verify_sees_one_snapshot_while_appends_continue(chain):
    db, _ = chain
    with db.connect("app") as reader, db.connect("app") as writer:
        import reflex.ledger.verify as verify_mod

        real_feed = verify_mod.ChainChecker.feed
        appended = []

        def feed_then_append(self, row):
            if not appended:
                with writer.transaction():
                    append_events(writer, samples.event())
                appended.append(True)
            return real_feed(self, row)

        verify_mod.ChainChecker.feed = feed_then_append
        try:
            result = verify_chain(reader, batch_size=4)
        finally:
            verify_mod.ChainChecker.feed = real_feed
    assert result.ok and result.head_seq == ENTRIES and result.entries_checked == ENTRIES
    assert _verify(db).head_seq == ENTRIES + 1


def test_async_verify_matches(chain):
    db, _ = chain
    _tamper(db, "UPDATE reflex.ledger SET payload = payload || '{\"x\": \"1\"}' WHERE seq = 7")

    async def run() -> VerifyResult:
        conn = await psycopg.AsyncConnection.connect(db.conninfo("app"), autocommit=True)
        try:
            return await verify_chain_async(conn, batch_size=4)
        finally:
            await conn.close()

    result = asyncio.run(run())
    assert result == _verify(db)
    assert result.first_break_seq == 7


def test_occurred_at_is_database_time_in_utc_micros(chain):
    db, _ = chain
    with db.connect("super") as conn:
        occurred, canonical = conn.execute(
            "SELECT occurred_at, canonical FROM reflex.ledger WHERE seq = 1").fetchone()
    assert json.loads(canonical)["occurred_at"] == occurred.astimezone(dt.UTC).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ")
