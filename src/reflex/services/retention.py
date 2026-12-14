"""Daily retention, 03:30 UTC (spec 12.4) [REQ-DATA-005].

- ``reflex.alerts.raw`` older than 180 days is purged in batches of 1,000:
  ``raw = NULL, raw_purged_at = now()``. The ledger is untouched:
  ``alert_received`` carries ``raw_sha256``, so verify still passes (AT-054).
- Sessions revoked or expired more than 7 days ago are deleted.
- Enrichment cache rows past ``expires_at`` are deleted.

Each raw batch commits on its own, so a long purge never holds a long
transaction; the session and cache deletes and the ``settings.daily_jobs``
date (when the 03:30 job runs it) share the final transaction, so a restart
re-runs only a job that did not complete. Times are database time (the frozen
``reflex.test_now`` GUC in test builds).
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from typing import Final

import psycopg
from psycopg import sql
from psycopg_pool import AsyncConnectionPool

from reflex.constants import RETENTION_BATCH, RETENTION_RAW_DAYS, RETENTION_SESSION_DAYS
from reflex.services.clock import now_sql

_DAYS: Final = 86400


def _purge_raw_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "UPDATE reflex.alerts SET raw = NULL, raw_purged_at = {now}"
        " WHERE id IN (SELECT id FROM reflex.alerts WHERE raw IS NOT NULL"
        " AND received_at < {now} - make_interval(secs => %s) ORDER BY received_at LIMIT %s"
        " FOR UPDATE SKIP LOCKED)"
    ).format(now=now_sql(test_mode))


def _delete_sessions_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "DELETE FROM reflex.sessions WHERE revoked_at < {now} - make_interval(secs => %s)"
        " OR absolute_expires_at < {now} - make_interval(secs => %s)"
    ).format(now=now_sql(test_mode))


def _delete_cache_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL("DELETE FROM reflex.enrichment_cache WHERE expires_at < {now}").format(
        now=now_sql(test_mode))


_DAILY_JOB_SQL: Final = (
    "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
    " VALUES (NULL, 'daily_jobs', jsonb_build_object(%s::text, %s::text), %s)"
    " ON CONFLICT (tenant_id, key) DO UPDATE SET value = reflex.settings.value || EXCLUDED.value,"
    " updated_at = now(), updated_by = EXCLUDED.updated_by"
)


@dataclass(frozen=True)
class RetentionResult:
    """Row counts of one retention run."""

    raw_purged: int
    sessions_deleted: int
    cache_deleted: int

    def to_json(self) -> dict[str, int]:
        return {"raw_purged": self.raw_purged, "sessions_deleted": self.sessions_deleted,
                "cache_deleted": self.cache_deleted}


async def purge_raw_batch(
    conn: psycopg.AsyncConnection, *, test_mode: bool, batch: int = RETENTION_BATCH
) -> int:
    """Purge at most ``batch`` raw documents older than 180 days; return how many."""
    cur = await conn.execute(_purge_raw_sql(test_mode), (RETENTION_RAW_DAYS * _DAYS, batch))
    return cur.rowcount


async def record_daily_job_async(
    conn: psycopg.AsyncConnection, job: str, day: dt.date, *, updated_by: str
) -> None:
    """Merge ``{"<job>": "YYYY-MM-DD"}`` into ``settings.daily_jobs`` (caller's transaction)."""
    await conn.execute(_DAILY_JOB_SQL, (job, day.isoformat(), updated_by))


async def run_retention(
    pool: AsyncConnectionPool, *, test_mode: bool, batch: int = RETENTION_BATCH,
    daily_job: tuple[str, dt.date, str] | None = None,
) -> RetentionResult:
    """The whole 03:30 job. ``daily_job`` is ``(job, day, updated_by)`` to record completion."""
    raw = 0
    while True:
        async with pool.connection() as conn, conn.transaction():
            n = await purge_raw_batch(conn, test_mode=test_mode, batch=batch)
        raw += n
        if n < batch:
            break
    async with pool.connection() as conn, conn.transaction():
        week = RETENTION_SESSION_DAYS * _DAYS
        cur = await conn.execute(_delete_sessions_sql(test_mode), (week, week))
        sessions = cur.rowcount
        cur = await conn.execute(_delete_cache_sql(test_mode))
        cache = cur.rowcount
        if daily_job is not None:
            job, day, updated_by = daily_job
            await record_daily_job_async(conn, job, day, updated_by=updated_by)
    return RetentionResult(raw_purged=raw, sessions_deleted=sessions, cache_deleted=cache)
