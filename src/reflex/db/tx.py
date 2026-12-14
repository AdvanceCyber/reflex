"""Transaction, savepoint and row-lock helpers (spec 3.5, 4.2) [REQ-DATA-003, REQ-LED-004].

Every run transition runs in one transaction (spec 4.2): the run row is
locked first with ``SELECT … FOR UPDATE`` (:func:`lock_run`), then the approval
row where relevant (:func:`lock_approval`), then the grouping or proposal
advisory lock (:func:`class_xact_lock`), and the ledger lock last
(:func:`advisory_xact_lock` with ``LOCK_LEDGER_APPEND``, taken by the ledger
append). Transactions run at the server default ``READ COMMITTED``.

Each helper exists in a synchronous form (CLI, backup) and an asyncio form
(API services, worker) with the same name plus ``_async``.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from typing import Any
from uuid import UUID

import psycopg
from psycopg.pq import TransactionStatus
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool, ConnectionPool

from reflex.constants import LOCK_CLASS_GROUPING, LOCK_CLASS_PROPOSAL

_INT64_MIN = -(2**63)
_INT64_MAX = 2**63 - 1
_LOCK_CLASSES = frozenset({LOCK_CLASS_GROUPING, LOCK_CLASS_PROPOSAL})

_LOCK_RUN_SQL = "SELECT * FROM reflex.runs WHERE id = %s FOR UPDATE"
_LOCK_APPROVAL_SQL = "SELECT * FROM reflex.approvals WHERE run_id = %s FOR UPDATE"
_XACT_LOCK_SQL = "SELECT pg_advisory_xact_lock(%s::bigint)"
_CLASS_LOCK_SQL = "SELECT pg_advisory_xact_lock(%s::int4, hashtext(%s))"


class NotInTransaction(RuntimeError):
    """A helper that needs an open transaction was called outside one."""


def _require_tx(conn: psycopg.Connection | psycopg.AsyncConnection) -> None:
    if conn.info.transaction_status != TransactionStatus.INTRANS:
        raise NotInTransaction("this helper must run inside an open transaction")


def _check_key(key: int) -> int:
    if not isinstance(key, int) or not _INT64_MIN <= key <= _INT64_MAX:
        raise ValueError("advisory lock key must be a signed 64-bit integer")
    return key


def _check_class(lock_class: int) -> int:
    if lock_class not in _LOCK_CLASSES:
        raise ValueError(f"unknown advisory lock class {lock_class!r}")
    return lock_class


# --------------------------------------------------------------------------
# Synchronous
# --------------------------------------------------------------------------
@contextmanager
def transaction(pool: ConnectionPool) -> Iterator[psycopg.Connection]:
    """Borrow a connection and run one transaction: commit on success, roll back on error."""
    with pool.connection() as conn, conn.transaction():
        yield conn


@contextmanager
def savepoint(conn: psycopg.Connection) -> Iterator[psycopg.Connection]:
    """A savepoint inside the open transaction; an exception rolls back to it and re-raises."""
    _require_tx(conn)
    with conn.transaction():
        yield conn


def lock_run(conn: psycopg.Connection, run_id: UUID | str) -> dict[str, Any] | None:
    """``SELECT … FROM reflex.runs WHERE id = $1 FOR UPDATE``; ``None`` if no such run."""
    _require_tx(conn)
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(_LOCK_RUN_SQL, (str(run_id),))
        return cur.fetchone()


def lock_approval(conn: psycopg.Connection, run_id: UUID | str) -> dict[str, Any] | None:
    """Lock the approval row of a run (taken after :func:`lock_run`)."""
    _require_tx(conn)
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(_LOCK_APPROVAL_SQL, (str(run_id),))
        return cur.fetchone()


def advisory_xact_lock(conn: psycopg.Connection, key: int) -> None:
    """``pg_advisory_xact_lock(key)`` for a fixed bigint key (spec 3.5)."""
    _require_tx(conn)
    conn.execute(_XACT_LOCK_SQL, (_check_key(key),))


def class_xact_lock(conn: psycopg.Connection, lock_class: int, text: str) -> None:
    """``pg_advisory_xact_lock(class, hashtext(text))`` for the grouping and proposal locks."""
    _require_tx(conn)
    conn.execute(_CLASS_LOCK_SQL, (_check_class(lock_class), text))


# --------------------------------------------------------------------------
# asyncio
# --------------------------------------------------------------------------
@asynccontextmanager
async def transaction_async(pool: AsyncConnectionPool) -> AsyncIterator[psycopg.AsyncConnection]:
    """Asyncio form of :func:`transaction`."""
    async with pool.connection() as conn, conn.transaction():
        yield conn


@asynccontextmanager
async def savepoint_async(
    conn: psycopg.AsyncConnection,
) -> AsyncIterator[psycopg.AsyncConnection]:
    """Asyncio form of :func:`savepoint`."""
    _require_tx(conn)
    async with conn.transaction():
        yield conn


async def lock_run_async(
    conn: psycopg.AsyncConnection, run_id: UUID | str
) -> dict[str, Any] | None:
    """Asyncio form of :func:`lock_run`."""
    _require_tx(conn)
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_LOCK_RUN_SQL, (str(run_id),))
        return await cur.fetchone()


async def lock_approval_async(
    conn: psycopg.AsyncConnection, run_id: UUID | str
) -> dict[str, Any] | None:
    """Asyncio form of :func:`lock_approval`."""
    _require_tx(conn)
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_LOCK_APPROVAL_SQL, (str(run_id),))
        return await cur.fetchone()


async def advisory_xact_lock_async(conn: psycopg.AsyncConnection, key: int) -> None:
    """Asyncio form of :func:`advisory_xact_lock`."""
    _require_tx(conn)
    await conn.execute(_XACT_LOCK_SQL, (_check_key(key),))


async def class_xact_lock_async(
    conn: psycopg.AsyncConnection, lock_class: int, text: str
) -> None:
    """Asyncio form of :func:`class_xact_lock`."""
    _require_tx(conn)
    await conn.execute(_CLASS_LOCK_SQL, (_check_class(lock_class), text))
