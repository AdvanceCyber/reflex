"""Pool and transaction helpers (reflex.db.pool, reflex.db.tx; spec 3.5, 4.2)."""

from __future__ import annotations

import threading
import time

import psycopg
import pytest

from conftest import insert_run
from reflex.constants import LOCK_CLASS_PROPOSAL, LOCK_LEDGER_APPEND, TENANT_ZERO_ID
from reflex.db import pool as dbpool
from reflex.db import tx


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def app_pool(db):
    p = dbpool.open_pool(db.settings(), password=db.cluster.app_password, name="test-sync")
    try:
        yield p
    finally:
        p.close()


def test_pool_connects_as_reflex_app(app_pool):
    with app_pool.connection() as conn:
        user, app_name, path = conn.execute(
            "SELECT current_user, current_setting('application_name'),"
            " current_setting('search_path')"
        ).fetchone()
    assert (user, app_name, path) == ("reflex_app", "test-sync", "reflex")


def test_transaction_commits_and_rolls_back(app_pool):
    with tx.transaction(app_pool) as conn:
        conn.execute(
            "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
            " VALUES (NULL, 'last_backup', '\"a\"', 'test')"
        )
    with pytest.raises(RuntimeError), tx.transaction(app_pool) as conn:
        conn.execute("UPDATE reflex.settings SET value = '\"b\"' WHERE key = 'last_backup'")
        raise RuntimeError("abort")
    with app_pool.connection() as conn:
        value = conn.execute(
            "SELECT value FROM reflex.settings WHERE key = 'last_backup'"
        ).fetchone()[0]
    assert value == "a"


def test_savepoint_rolls_back_only_its_part(app_pool):
    with tx.transaction(app_pool) as conn:
        run_id = insert_run(conn, "proposed", srcip="198.51.100.7")
        # Same (tenant, srcip_key) in flight: runs_inflight_uq fires inside the savepoint.
        with pytest.raises(psycopg.errors.UniqueViolation), tx.savepoint(conn):
            insert_run(conn, "proposed", srcip="198.51.100.7")
        assert conn.execute("SELECT count(*) FROM reflex.runs").fetchone()[0] == 1
    with app_pool.connection() as conn:
        assert conn.execute("SELECT id::text FROM reflex.runs").fetchall() == [(run_id,)]


def test_helpers_refuse_to_run_outside_a_transaction(db):
    with db.connect("app", autocommit=True) as conn:
        with pytest.raises(tx.NotInTransaction):
            tx.lock_run(conn, "00000000-0000-4000-8000-000000000000")
        with pytest.raises(tx.NotInTransaction), tx.savepoint(conn):
            pass
        with pytest.raises(tx.NotInTransaction):
            tx.advisory_xact_lock(conn, LOCK_LEDGER_APPEND)


def test_lock_run_and_approval(app_pool):
    with tx.transaction(app_pool) as conn:
        run_id = insert_run(conn, "proposed", srcip="198.51.100.8")
        conn.execute(
            "INSERT INTO reflex.approvals (tenant_id, run_id, deadline)"
            " VALUES (%s, %s, now() + interval '900 seconds')",
            (TENANT_ZERO_ID, run_id),
        )
    with tx.transaction(app_pool) as conn:
        row = tx.lock_run(conn, run_id)
        approval = tx.lock_approval(conn, run_id)
        assert row["state"] == "proposed" and str(row["id"]) == run_id
        assert approval["status"] == "pending"
        assert tx.lock_run(conn, "00000000-0000-4000-8000-000000000000") is None


def test_lock_run_blocks_a_concurrent_transaction(app_pool):
    with tx.transaction(app_pool) as conn:
        run_id = insert_run(conn, "proposed", srcip="198.51.100.9")
    waited: list[float] = []

    def second() -> None:
        with tx.transaction(app_pool) as other:
            start = time.monotonic()
            tx.lock_run(other, run_id)
            waited.append(time.monotonic() - start)

    with tx.transaction(app_pool) as conn:
        tx.lock_run(conn, run_id)
        worker = threading.Thread(target=second)
        worker.start()
        time.sleep(0.5)
        assert worker.is_alive()  # still waiting on the row lock
    worker.join(5)
    assert waited and waited[0] >= 0.4


def test_advisory_locks(app_pool):
    with pytest.raises(ValueError):
        with tx.transaction(app_pool) as conn:
            tx.advisory_xact_lock(conn, 2**63)
    with pytest.raises(ValueError):
        with tx.transaction(app_pool) as conn:
            tx.class_xact_lock(conn, 1, "x")
    with tx.transaction(app_pool) as conn:
        tx.advisory_xact_lock(conn, LOCK_LEDGER_APPEND)
        tx.class_xact_lock(conn, LOCK_CLASS_PROPOSAL, TENANT_ZERO_ID)
        locks = conn.execute(
            "SELECT objsubid, (classid::bigint << 32) | objid::bigint, classid"
            " FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()"
        ).fetchall()
    assert (1, LOCK_LEDGER_APPEND, LOCK_LEDGER_APPEND >> 32) in locks
    assert any(subid == 2 and classid == LOCK_CLASS_PROPOSAL for subid, _, classid in locks)


@pytest.mark.anyio
async def test_async_pool_and_helpers(db):
    p = await dbpool.open_async_pool(db.settings(), password=db.cluster.app_password,
                                     name="test-async")
    try:
        async with tx.transaction_async(p) as conn:
            cur = await conn.execute("SELECT current_user")
            assert await cur.fetchone() == ("reflex_app",)
            await tx.advisory_xact_lock_async(conn, LOCK_LEDGER_APPEND)
            await tx.class_xact_lock_async(conn, LOCK_CLASS_PROPOSAL, TENANT_ZERO_ID)
            assert await tx.lock_run_async(conn, "00000000-0000-4000-8000-000000000000") is None
            assert await tx.lock_approval_async(
                conn, "00000000-0000-4000-8000-000000000000") is None
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                async with tx.savepoint_async(conn):
                    await conn.execute("DELETE FROM reflex.ledger")
            cur = await conn.execute("SELECT 1")
            assert await cur.fetchone() == (1,)
    finally:
        await p.close()
    conn = await dbpool.connect_async(db.settings(), password=db.cluster.app_password,
                                      application_name="test-lock")
    try:
        cur = await conn.execute("SELECT pg_try_advisory_lock(%s)", (LOCK_LEDGER_APPEND,))
        assert (await cur.fetchone()) == (True,)
    finally:
        await conn.close()


def test_dedicated_connection(db):
    with dbpool.connect(db.settings(), password=db.cluster.app_password,
                        application_name="test-dedicated") as conn:
        assert conn.autocommit
        assert conn.execute("SELECT current_setting('application_name')").fetchone() == (
            "test-dedicated",
        )
