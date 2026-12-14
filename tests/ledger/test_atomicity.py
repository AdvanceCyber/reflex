"""AT-013: the state change and its ledger entry commit together or not at all (spec 3.7).

[REQ-LED-003]. A fault after the state update and the append, before commit,
leaves neither the new state nor a ledger entry; a ledger insert failure
(the link guard rejects it, or the row collides) raises
``LedgerAppendError`` with the SQLSTATE and blocks the decision; an invalid
event is refused before the ledger lock and blocks it as well.
"""

from __future__ import annotations

import asyncio

import psycopg
import pytest
import samples

from conftest import GENESIS_HASH, insert_run
from reflex.constants import TENANT_ZERO_ID
from reflex.db.tx import NotInTransaction, lock_run
from reflex.ledger.append import LedgerAppendError, append_events, append_events_async
from reflex.ledger.events import Event, LedgerEventError

pytestmark = pytest.mark.at("AT-013")


class Fault(RuntimeError):
    """Injected between the append and the commit."""


@pytest.fixture
def proposed(db):
    with db.connect("app") as conn:
        run_id = insert_run(conn, "proposed", srcip="198.51.100.40")
    return db, run_id


def _decision(run_id: str) -> Event:
    subject, payload = samples.sample("decision_accepted")
    subject["run_id"] = run_id
    return Event("decision_accepted", TENANT_ZERO_ID, "approver", "telegram:4242", subject,
                 payload)


def _approve(conn: psycopg.Connection, run_id: str) -> None:
    assert lock_run(conn, run_id)["state"] == "proposed"
    conn.execute("UPDATE reflex.runs SET state = 'approved' WHERE id = %s", (run_id,))


def _state(db, run_id: str) -> tuple:
    with db.connect("super") as conn:
        state = conn.execute("SELECT state FROM reflex.runs WHERE id = %s", (run_id,)).fetchone()
        count = conn.execute("SELECT count(*) FROM reflex.ledger").fetchone()[0]
        head = conn.execute("SELECT seq, hash FROM reflex.ledger_head").fetchone()
    return state[0], count, (head[0], bytes(head[1]))


def test_commit_keeps_both(proposed):
    db, run_id = proposed
    with db.connect("app") as conn, conn.transaction():
        _approve(conn, run_id)
        result = append_events(conn, _decision(run_id))
    assert _state(db, run_id) == ("approved", 1, result.head)


def test_fault_before_commit_leaves_neither(proposed):
    db, run_id = proposed
    with db.connect("app") as conn:
        with pytest.raises(Fault), conn.transaction():
            _approve(conn, run_id)
            append_events(conn, _decision(run_id))
            raise Fault("injected after the append, before commit")
    assert _state(db, run_id) == ("proposed", 0, (0, GENESIS_HASH))


def _corrupt_head(db, seq: int, digest: bytes) -> None:
    """A superuser rewrites ledger_head with triggers off (the 12.5.1 failure case)."""
    with db.connect("super") as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute("UPDATE reflex.ledger_head SET seq = %s, hash = %s", (seq, digest))


def _insert_proposed(db, srcip: str) -> str:
    with db.connect("app") as conn:
        return insert_run(conn, "proposed", srcip=srcip)


def test_ledger_insert_failure_blocks_the_decision(proposed):
    db, first = proposed
    with db.connect("app") as conn, conn.transaction():
        _approve(conn, first)
        append_events(conn, _decision(first))
    # Lower the head below the existing row: the next append reuses seq 1,
    # passes the link guard and collides on the primary key.
    _corrupt_head(db, 0, GENESIS_HASH)
    second = _insert_proposed(db, "198.51.100.41")
    with db.connect("app") as conn:
        with pytest.raises(LedgerAppendError) as info, conn.transaction():
            _approve(conn, second)
            append_events(conn, _decision(second))
    assert info.value.sqlstate == "23505"
    state, count, head = _state(db, second)
    assert (state, count, head) == ("proposed", 1, (0, GENESIS_HASH))


def test_head_hash_rewrite_makes_the_guard_refuse(proposed, monkeypatch):
    db, run_id = proposed
    with db.connect("app") as conn, conn.transaction():
        append_events(conn, samples.event())
    # The app computes prev_hash from the head it reads; make the guard see a
    # different head by rewriting it between the app's read and its insert.
    import reflex.ledger.append as append_mod

    real_rows = append_mod._rows

    def rows_then_tamper(prepared, head_seq, head_hash, now):
        out = real_rows(prepared, head_seq, head_hash, now)
        _corrupt_head(db, head_seq, b"\x22" * 32)
        return out

    monkeypatch.setattr(append_mod, "_rows", rows_then_tamper)
    with db.connect("app") as conn:
        conn.execute("SET lock_timeout = '5s'")
        with pytest.raises(LedgerAppendError) as info, conn.transaction():
            _approve(conn, run_id)
            append_events(conn, _decision(run_id))
    assert info.value.sqlstate == "P0001"
    assert "ledger" in str(info.value)
    state, count, _ = _state(db, run_id)
    assert (state, count) == ("proposed", 1)


def test_invalid_event_blocks_the_decision(proposed):
    db, run_id = proposed
    bad = Event("decision_accepted", TENANT_ZERO_ID, "approver", "telegram:4242",
                {"run_id": run_id}, {"decision": "approved"})
    with db.connect("app") as conn:
        with pytest.raises(LedgerEventError), conn.transaction():
            _approve(conn, run_id)
            append_events(conn, bad)
    assert _state(db, run_id) == ("proposed", 0, (0, GENESIS_HASH))


def test_append_needs_an_open_transaction(db):
    with db.connect("app") as conn, pytest.raises(NotInTransaction):
        append_events(conn, samples.event())


def test_async_fault_before_commit_leaves_neither(proposed):
    db, run_id = proposed

    async def scenario() -> None:
        conn = await psycopg.AsyncConnection.connect(db.conninfo("app"), autocommit=True)
        try:
            with pytest.raises(Fault):
                async with conn.transaction():
                    await conn.execute(
                        "UPDATE reflex.runs SET state = 'approved' WHERE id = %s", (run_id,))
                    await append_events_async(conn, _decision(run_id))
                    raise Fault("injected")
            async with conn.transaction():
                result = await append_events_async(conn, samples.event())
            assert result.head[0] == 1
        finally:
            await conn.close()

    asyncio.run(scenario())
    state, count, _ = _state(db, run_id)
    assert (state, count) == ("proposed", 1)
