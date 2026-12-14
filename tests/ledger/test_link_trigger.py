"""AT-083: the database-side link guard (spec 3.3) [REQ-CISO-023, CISO N-03].

As ``reflex_app``: a wrong ``prev_hash``, a wrong ``hash``, a skipped ``seq``,
a canonical text that disagrees with the columns, and any direct write to
``ledger_head`` all error; a temporary-table shadow of ``ledger_head`` cannot
be created by the app role, and even where a role can create one (the
superuser) the guard ignores it and the chain stays valid.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json

import psycopg
import pytest

from conftest import GENESIS_HASH, LEDGER_INSERT_SQL, build_ledger_row

pytestmark = pytest.mark.at("AT-083")


def _insert(conn: psycopg.Connection, row) -> None:
    conn.execute(LEDGER_INSERT_SQL, row.params())


def _head(db) -> tuple:
    with db.connect("super") as conn:
        return conn.execute("SELECT seq, hash FROM reflex.ledger_head").fetchone()


def _verify_chain(db) -> int:
    """Recompute the chain from genesis exactly as spec 3.7 defines it."""
    with db.connect("super") as conn:
        rows = conn.execute(
            "SELECT seq, canonical, prev_hash, hash FROM reflex.ledger ORDER BY seq"
        ).fetchall()
    prev = GENESIS_HASH
    for expected_seq, (seq, canonical, prev_hash, digest) in enumerate(rows, start=1):
        assert seq == expected_seq
        assert bytes(prev_hash) == prev
        assert hashlib.sha256(prev + canonical.encode("utf-8")).digest() == bytes(digest)
        prev = bytes(digest)
    assert _head(db) == ((len(rows), prev) if rows else (0, GENESIS_HASH))
    return len(rows)


@pytest.fixture
def one_entry(db):
    first = build_ledger_row(1, GENESIS_HASH)
    with db.connect("app") as conn:
        _insert(conn, first)
    return db, first


def test_valid_entries_advance_the_head(one_entry):
    db, first = one_entry
    assert _head(db) == (1, first.hash)
    second = build_ledger_row(2, first.hash)
    with db.connect("app") as conn:
        _insert(conn, second)
    assert _verify_chain(db) == 2


def _rehash(row, **changes):
    """Apply changes and recompute hash so only the intended field is wrong."""
    row = dataclasses.replace(row, **changes)
    return dataclasses.replace(
        row, hash=hashlib.sha256(row.prev_hash + row.canonical.encode("utf-8")).digest()
    )


def test_wrong_prev_hash_rejected(one_entry):
    db, first = one_entry
    bad = build_ledger_row(2, b"\x01" * 32)  # internally consistent, wrong link
    with db.connect("app") as conn, pytest.raises(
        psycopg.errors.RaiseException, match="ledger_prev_hash_mismatch"
    ):
        _insert(conn, bad)
    assert _verify_chain(db) == 1


def test_wrong_hash_rejected(one_entry):
    db, first = one_entry
    bad = dataclasses.replace(build_ledger_row(2, first.hash), hash=b"\x02" * 32)
    with db.connect("app") as conn, pytest.raises(
        psycopg.errors.RaiseException, match="ledger_hash_mismatch"
    ):
        _insert(conn, bad)
    assert _verify_chain(db) == 1


@pytest.mark.parametrize("seq", [1, 3, 100])
def test_skipped_or_repeated_seq_rejected(one_entry, seq):
    db, first = one_entry
    bad = build_ledger_row(seq, first.hash)
    with db.connect("app") as conn, pytest.raises(
        psycopg.errors.RaiseException, match="ledger_seq_mismatch"
    ):
        _insert(conn, bad)
    assert _verify_chain(db) == 1


@pytest.mark.parametrize(
    "field,value",
    [
        ("event_type", "alert_received"),
        ("actor_id", "cli:someone-else"),
        ("actor_type", "user"),
        ("payload", {"setting": "test", "old": "0", "new": "999", "note": "wp04 test"}),
        ("subject", {"run_id": "00000000-0000-4000-8000-000000000001"}),
        ("occurred_at", "2026-01-01T00:00:00.000000Z"),
    ],
)
def test_columns_must_match_canonical(one_entry, field, value):
    db, first = one_entry
    good = build_ledger_row(2, first.hash)
    bad = dataclasses.replace(good, **{field: value})  # canonical and hash stay "good"
    with db.connect("app") as conn, pytest.raises(
        psycopg.errors.RaiseException, match="ledger_canonical_mismatch"
    ):
        _insert(conn, bad)
    assert _verify_chain(db) == 1


def test_canonical_tenant_mismatch_rejected(one_entry):
    db, first = one_entry
    good = build_ledger_row(2, first.hash)
    obj = json.loads(good.canonical)
    obj["tenant_id"] = "00000000-0000-4000-8000-0000000000ff"
    import rfc8785

    bad = _rehash(good, canonical=rfc8785.dumps(obj).decode())
    with db.connect("app") as conn, pytest.raises(
        psycopg.errors.RaiseException, match="ledger_canonical_mismatch"
    ):
        _insert(conn, bad)
    assert _verify_chain(db) == 1


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE reflex.ledger_head SET seq = seq + 1",
        "UPDATE reflex.ledger_head SET hash = decode(repeat('00', 32), 'hex')",
        "INSERT INTO reflex.ledger_head (id, seq, hash) VALUES (gen_random_uuid(), 9,"
        " decode(repeat('00', 32), 'hex'))",
        "DELETE FROM reflex.ledger_head",
    ],
)
def test_direct_head_writes_rejected_for_app(one_entry, statement):
    db, first = one_entry
    with db.connect("app") as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(statement)
    assert _head(db) == (1, first.hash)


def test_direct_head_update_rejected_even_for_owner(one_entry):
    db, first = one_entry
    with db.connect("owner") as conn, pytest.raises(
        psycopg.errors.RaiseException, match="advanced only by the link guard"
    ):
        conn.execute("UPDATE reflex.ledger_head SET seq = 5")
    assert _head(db) == (1, first.hash)


def test_app_cannot_shadow_with_a_temp_table(one_entry):
    db, first = one_entry
    with db.connect("app") as conn:
        for statement in (
            "CREATE TEMP TABLE ledger_head (id uuid, seq bigint, hash bytea,"
            " updated_at timestamptz)",
            "CREATE TEMP TABLE ledger (seq bigint)",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement)
        # Even naming pg_temp first in the session search_path changes nothing.
        conn.execute("SET search_path = pg_temp, reflex")
        second = build_ledger_row(2, first.hash)
        _insert(conn, second)
    assert _verify_chain(db) == 2


def test_superuser_temp_shadow_is_ignored_by_the_guard(one_entry):
    """Where a temp table can exist, the fixed search_path and qualified names ignore it."""
    db, first = one_entry
    with db.connect("super") as conn:
        conn.execute(
            "CREATE TEMP TABLE ledger_head (id uuid, seq bigint, hash bytea,"
            " updated_at timestamptz)"
        )
        conn.execute(
            "INSERT INTO pg_temp.ledger_head VALUES"
            " ('00000000-0000-4000-8000-00000000c0de', 41, decode(repeat('ab', 32), 'hex'), now())"
        )
        conn.execute("SET search_path = pg_temp, reflex")
        # A row chained to the shadow head is refused ...
        forged = build_ledger_row(42, bytes.fromhex("ab" * 32))
        with pytest.raises(psycopg.errors.RaiseException, match="ledger_seq_mismatch"):
            _insert(conn, forged)
        # ... and a row chained to the real head is accepted; the shadow is untouched.
        second = build_ledger_row(2, first.hash)
        _insert(conn, second)
        assert conn.execute("SELECT seq FROM pg_temp.ledger_head").fetchone() == (41,)
    assert _verify_chain(db) == 2


def test_failed_append_rolls_back_the_whole_transaction(one_entry):
    """A guard error aborts the transaction, so no partial chain is ever committed."""
    db, first = one_entry
    second = build_ledger_row(2, first.hash)
    bad = build_ledger_row(4, second.hash)
    with db.connect("app", autocommit=False) as conn:
        _insert(conn, second)
        with pytest.raises(psycopg.errors.RaiseException):
            _insert(conn, bad)
        conn.rollback()
    assert _verify_chain(db) == 1
