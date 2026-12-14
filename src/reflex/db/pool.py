"""psycopg connection pools and dedicated connections (spec 3.1, 3.5, 4.5).

Every runtime service and the CLI connect as ``reflex_app`` (spec 3.1); its
``search_path`` is ``reflex`` (set on the role by the bootstrap), and every
query schema-qualifies its tables anyway. The role has ``CONNECTION LIMIT
40``; the default pool size keeps the four long-running services, the two
worker lock connections and the CLI well inside it.

Rules from spec 3.5 that this module serves: the session advisory locks live
on dedicated connections (:func:`connect`, :func:`connect_async`) that never
run application queries, and no transaction-pooling proxy sits in front of
PostgreSQL, so a pooled connection is always a real server session.
"""

from __future__ import annotations

from typing import Final

import psycopg
from psycopg.conninfo import make_conninfo
from psycopg_pool import AsyncConnectionPool, ConnectionPool

from reflex.config import Settings

APP_ROLE: Final = "reflex_app"
MIGRATE_ROLE: Final = "reflex_migrate"
SUPERUSER_ROLE: Final = "postgres"
OWNER_ROLE: Final = "reflex_owner"

CONNECT_TIMEOUT_S: Final = 10
POOL_MIN_SIZE: Final = 1
POOL_MAX_SIZE: Final = 8  # 4 services x 8 + 2 lock connections + CLI < CONNECTION LIMIT 40
POOL_TIMEOUT_S: Final = 10.0  # wait for a free connection before failing the request


def conninfo(
    settings: Settings,
    *,
    password: str,
    user: str = APP_ROLE,
    application_name: str = "reflex",
    dbname: str | None = None,
) -> str:
    """Return a libpq conninfo string for ``user`` on the configured database.

    The password travels only in the conninfo (SCRAM authentication), never
    in SQL text.
    """
    return make_conninfo(
        host=settings.db_host,
        port=settings.db_port,
        dbname=dbname or settings.db_name,
        user=user,
        password=password,
        application_name=application_name,
        connect_timeout=CONNECT_TIMEOUT_S,
    )


def open_pool(
    settings: Settings,
    *,
    password: str,
    name: str,
    min_size: int = POOL_MIN_SIZE,
    max_size: int = POOL_MAX_SIZE,
) -> ConnectionPool:
    """Open a synchronous ``reflex_app`` pool (CLI, backup); waits for the first connection."""
    pool = ConnectionPool(
        conninfo(settings, password=password, application_name=name),
        name=name,
        min_size=min_size,
        max_size=max_size,
        timeout=POOL_TIMEOUT_S,
        check=ConnectionPool.check_connection,
        open=False,
    )
    pool.open(wait=True, timeout=POOL_TIMEOUT_S)
    return pool


async def open_async_pool(
    settings: Settings,
    *,
    password: str,
    name: str,
    min_size: int = POOL_MIN_SIZE,
    max_size: int = POOL_MAX_SIZE,
) -> AsyncConnectionPool:
    """Open an asyncio ``reflex_app`` pool (API services, worker); waits for one connection."""
    pool = AsyncConnectionPool(
        conninfo(settings, password=password, application_name=name),
        name=name,
        min_size=min_size,
        max_size=max_size,
        timeout=POOL_TIMEOUT_S,
        check=AsyncConnectionPool.check_connection,
        open=False,
    )
    await pool.open(wait=True, timeout=POOL_TIMEOUT_S)
    return pool


def connect(
    settings: Settings, *, password: str, application_name: str, autocommit: bool = True
) -> psycopg.Connection:
    """A dedicated ``reflex_app`` connection outside any pool (session locks, LISTEN)."""
    return psycopg.connect(
        conninfo(settings, password=password, application_name=application_name),
        autocommit=autocommit,
    )


async def connect_async(
    settings: Settings, *, password: str, application_name: str, autocommit: bool = True
) -> psycopg.AsyncConnection:
    """Asyncio form of :func:`connect`."""
    return await psycopg.AsyncConnection.connect(
        conninfo(settings, password=password, application_name=application_name),
        autocommit=autocommit,
    )
