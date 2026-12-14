"""Daily jobs of the active worker and the anchor job (spec 4.5, 6.8, 12.4, 12.5, 12.7, 12.8)
[REQ-LED-006, REQ-LED-008, REQ-DATA-005, REQ-OPS-010, REQ-CISO-022].

UTC schedule, each job tracked in ``settings.daily_jobs`` (``{"<job>":
"YYYY-MM-DD"}``) by the transaction that completes it, so a restart re-runs
only a job that has not completed today, once:

- 03:00 ``verify``: :func:`~reflex.ledger.verify.verify_chain_async`; ok →
  ``settings.last_verify`` (trigger ``daily``); a break → the 12.5 integrity
  path (flags, one notice, no ledger entry), then error
  ``ledger_integrity_failed`` after commit;
- 03:05 ``anchor``: :func:`anchor_async`;
- 03:30 ``retention``: :func:`reflex.services.retention.run_retention`.

"Today" and the time of day are database time (the frozen ``reflex.test_now``
GUC in test builds).

The anchor job (one transaction): take the ledger lock, read the head
``(seq, hash)`` and the statement time, insert the Telegram ``kind 'anchor'``
row (priority 2, text ``Reflex ledger anchor: seq=<n> hash=<hex> at=<ts>``),
record ``settings.last_anchor`` (with ``log_written: false``) and append
``ledger_head_anchored {anchored_seq, anchored_hash, sinks}``. After commit the
same three values go to ``anchor.log`` as one ``os.write`` on an ``O_APPEND``
descriptor; a failure logs ``anchor_log_failed`` and the daily-jobs task
retries the pending line every pass until it succeeds that day. ``reflex
ledger anchor-now`` runs the same job synchronously (:func:`anchor_sync`) and
never writes ``settings.daily_jobs``.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import psycopg
from psycopg import sql

from reflex import logs
from reflex.constants import (
    ACTOR_ANCHOR,
    ACTOR_SCHEDULER,
    ANCHOR_SINKS,
    DAILY_ANCHOR_AT,
    DAILY_JOB_ANCHOR,
    DAILY_JOB_RETENTION,
    DAILY_JOB_VERIFY,
    DAILY_JOBS_INTERVAL_S,
    DAILY_RETENTION_AT,
    DAILY_VERIFY_AT,
    EV_LEDGER_HEAD_ANCHORED,
    LOCK_ANCHOR,
    LOCK_LEDGER_APPEND,
)
from reflex.db.tx import advisory_xact_lock, advisory_xact_lock_async
from reflex.ledger.anchor import format_anchor_line
from reflex.ledger.append import LedgerAppendError, append_events, append_events_async
from reflex.ledger.canonical import format_timestamp
from reflex.ledger.events import Event
from reflex.ledger.verify import (
    record_integrity_failure_async,
    record_last_verify_async,
    verify_chain_async,
)
from reflex.services import retention
from reflex.services.clock import now_sql
from reflex.worker.scheduler import WorkerContext

log = logging.getLogger("reflex.daily")

ANCHOR_MESSAGE: Final = "Reflex ledger anchor: seq={seq} hash={hash} at={at}"


def _at(text: str) -> dt.time:
    hours, minutes = text.split(":")
    return dt.time(int(hours), int(minutes))


JOB_TIMES: Final = (
    (DAILY_JOB_VERIFY, _at(DAILY_VERIFY_AT)),
    (DAILY_JOB_ANCHOR, _at(DAILY_ANCHOR_AT)),
    (DAILY_JOB_RETENTION, _at(DAILY_RETENTION_AT)),
)

_HEAD_SQL: Final = (
    "SELECT seq, hash, date_trunc('microseconds', clock_timestamp()) FROM reflex.ledger_head"
    " WHERE id = '00000000-0000-4000-8000-00000000c0de'"
)
_LAST_ANCHORED_SQL: Final = (
    "SELECT payload FROM reflex.ledger WHERE event_type = 'ledger_head_anchored'"
    " ORDER BY seq DESC LIMIT 1"
)
_ANCHOR_ROW_SQL: Final = (
    "INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id, desired_text, priority)"
    " VALUES (%s, 'anchor', %s, %s, 2)"
)
_PUT_SQL: Final = (
    "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
    " VALUES (NULL, %s, %s::jsonb, %s)"
    " ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value,"
    " updated_at = now(), updated_by = EXCLUDED.updated_by"
)
_GET_SQL: Final = "SELECT value FROM reflex.settings WHERE tenant_id IS NULL AND key = %s"
_MARK_WRITTEN_SQL: Final = (
    "UPDATE reflex.settings SET value = jsonb_set(value, '{log_written}', 'true'::jsonb),"
    " updated_at = now() WHERE tenant_id IS NULL AND key = 'last_anchor'"
    " AND value->>'seq' = %s AND value->>'hash' = %s"
)


# --------------------------------------------------------------------------
# Anchor job
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class AnchorResult:
    """The head that was anchored, or the previous anchor when nothing new was written."""

    seq: int
    hash: str
    at: str
    ledger_seq: int | None  # seq of the ledger_head_anchored entry; None if already anchored
    already_anchored: bool = False

    @property
    def line(self) -> str:
        return f"reflex-anchor seq={self.seq} hash={self.hash} at={self.at}"

    def last_anchor_value(self, *, log_written: bool) -> dict[str, Any]:
        return {"seq": self.seq, "hash": self.hash, "at": self.at, "log_written": log_written}


def _anchor_texts(seq: int, digest: bytes, at: dt.datetime) -> tuple[str, str, str]:
    line = format_anchor_line(seq, digest, at)  # validates seq and hash length
    return bytes(digest).hex(), format_timestamp(at), line


def _already(payload: Any, head_seq: int, head_event_is_anchor: bool) -> bool:
    """Nothing but the previous anchor itself was appended since it anchored the head.

    The 12.8 idempotence rule ("head seq equals the newest anchored_seq"),
    read so that the anchor's own entry, which necessarily advances the head
    by one, does not count as new history.
    """
    if not isinstance(payload, dict):
        return False
    anchored = payload.get("anchored_seq")
    if not isinstance(anchored, int):
        return False
    return anchored == head_seq or (head_event_is_anchor and anchored == head_seq - 1)


_HEAD_EVENT_SQL: Final = "SELECT event_type FROM reflex.ledger WHERE seq = %s"


def _anchor_event(tenant_id: str, actor_type: str, actor_id: str, seq: int,
                  hex_hash: str) -> Event:
    return Event(event_type=EV_LEDGER_HEAD_ANCHORED, tenant_id=tenant_id,
                 actor_type=actor_type, actor_id=actor_id,
                 payload={"anchored_seq": seq, "anchored_hash": hex_hash, "sinks": ANCHOR_SINKS})


def anchor_sync(
    conn: psycopg.Connection, *, actor_type: str, actor_id: str, chat_id: int, tenant_id: str,
    skip_if_anchored: bool,
) -> AnchorResult:
    """The anchor transaction on a synchronous connection (``reflex ledger anchor-now``).

    Runs inside the caller's open transaction; the caller commits and then
    calls :func:`write_anchor_line_sync`.
    """
    advisory_xact_lock(conn, LOCK_ANCHOR)  # erratum E-01
    advisory_xact_lock(conn, LOCK_LEDGER_APPEND)
    seq, digest, at = conn.execute(_HEAD_SQL).fetchone()
    seq, digest = int(seq), bytes(digest)
    if skip_if_anchored:
        last = conn.execute(_LAST_ANCHORED_SQL).fetchone()
        head_event = conn.execute(_HEAD_EVENT_SQL, (seq,)).fetchone()
        is_anchor = head_event is not None and head_event[0] == EV_LEDGER_HEAD_ANCHORED
        if last is not None and _already(last[0], seq, is_anchor):
            prev = last[0]
            stored = conn.execute(_GET_SQL, ("last_anchor",)).fetchone()
            prev_at = stored[0].get("at") if stored and isinstance(stored[0], dict) else ""
            return AnchorResult(prev["anchored_seq"], prev["anchored_hash"], prev_at or "",
                                None, already_anchored=True)
    hex_hash, at_text, _line = _anchor_texts(seq, digest, at)
    conn.execute(_ANCHOR_ROW_SQL, (tenant_id, chat_id,
                                   ANCHOR_MESSAGE.format(seq=seq, hash=hex_hash, at=at_text)))
    result = AnchorResult(seq, hex_hash, at_text, None)
    conn.execute(_PUT_SQL, ("last_anchor", json.dumps(result.last_anchor_value(log_written=False)),
                            actor_id))
    appended = append_events(conn, _anchor_event(tenant_id, actor_type, actor_id, seq, hex_hash))
    return AnchorResult(seq, hex_hash, at_text, appended.entries[-1].seq)


async def anchor_async(
    conn: psycopg.AsyncConnection, *, actor_type: str, actor_id: str, chat_id: int,
    tenant_id: str,
) -> AnchorResult:
    """Asyncio form of :func:`anchor_sync` for the 03:05 job (always anchors)."""
    await advisory_xact_lock_async(conn, LOCK_ANCHOR)  # erratum E-01
    await advisory_xact_lock_async(conn, LOCK_LEDGER_APPEND)
    cur = await conn.execute(_HEAD_SQL)
    seq, digest, at = await cur.fetchone()
    seq, digest = int(seq), bytes(digest)
    hex_hash, at_text, _line = _anchor_texts(seq, digest, at)
    await conn.execute(_ANCHOR_ROW_SQL, (tenant_id, chat_id,
                                         ANCHOR_MESSAGE.format(seq=seq, hash=hex_hash,
                                                               at=at_text)))
    result = AnchorResult(seq, hex_hash, at_text, None)
    await conn.execute(_PUT_SQL, ("last_anchor",
                                  json.dumps(result.last_anchor_value(log_written=False)),
                                  actor_id))
    appended = await append_events_async(
        conn, _anchor_event(tenant_id, actor_type, actor_id, seq, hex_hash))
    return AnchorResult(seq, hex_hash, at_text, appended.entries[-1].seq)


def append_anchor_line(path: Path, line: str) -> bool:
    """One ``os.write`` of ``line + "\\n"`` on an ``O_APPEND`` descriptor; ``False`` on failure."""
    data = (line + "\n").encode("ascii")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            written = os.write(fd, data)
        finally:
            os.close(fd)
    except OSError as exc:
        logs.log_event(log, "anchor_log_failed", logging.ERROR, error=type(exc).__name__)
        return False
    if written != len(data):
        logs.log_event(log, "anchor_log_failed", logging.ERROR, error="short_write")
        return False
    return True


def write_anchor_line_sync(conn: psycopg.Connection, path: Path, result: AnchorResult) -> bool:
    """After commit: append the line, then mark ``settings.last_anchor.log_written``."""
    if not append_anchor_line(path, result.line):
        return False
    with conn.transaction():
        conn.execute(_MARK_WRITTEN_SQL, (str(result.seq), result.hash))
    return True


async def write_anchor_line_async(conn: psycopg.AsyncConnection, path: Path,
                                  result: AnchorResult) -> bool:
    """Asyncio form of :func:`write_anchor_line_sync` (``conn`` idle)."""
    if not append_anchor_line(path, result.line):
        return False
    async with conn.transaction():
        await conn.execute(_MARK_WRITTEN_SQL, (str(result.seq), result.hash))
    return True


# --------------------------------------------------------------------------
# Daily jobs
# --------------------------------------------------------------------------
def due_jobs(now: dt.datetime, done: Any) -> list[str]:
    """Jobs whose UTC time has passed today and whose ``daily_jobs`` date is not today."""
    now = now.astimezone(dt.UTC)
    today = now.date().isoformat()
    done = done if isinstance(done, dict) else {}
    return [job for job, at in JOB_TIMES if now.time() >= at and done.get(job) != today]


class DailyJobs:
    """The daily-jobs task: every 15 s, run whatever is due and retry a pending anchor line."""

    def __init__(self, ctx: WorkerContext, *, interval: float = DAILY_JOBS_INTERVAL_S) -> None:
        self.ctx = ctx
        self.interval = interval

    async def _state(self) -> tuple[dt.datetime, Any, Any]:
        async with self.ctx.pool.connection() as conn:
            cur = await conn.execute(sql.SQL("SELECT {}").format(now_sql(self.ctx.test_mode)))
            now = (await cur.fetchone())[0]
            cur = await conn.execute(_GET_SQL, ("daily_jobs",))
            row = await cur.fetchone()
            cur = await conn.execute(_GET_SQL, ("last_anchor",))
            anchor = await cur.fetchone()
        return now, None if row is None else row[0], None if anchor is None else anchor[0]

    async def run_due(self) -> list[str]:
        """One pass; returns the jobs that completed."""
        now, done, last_anchor = await self._state()
        today = now.astimezone(dt.UTC).date()
        await self._retry_anchor_line(last_anchor, today)
        completed = []
        for job in due_jobs(now, done):
            runner = {DAILY_JOB_VERIFY: self.verify, DAILY_JOB_ANCHOR: self.anchor,
                      DAILY_JOB_RETENTION: self.retention}[job]
            try:
                with logs.task(f"daily_{job}"):
                    await runner(today)
            except LedgerAppendError as exc:
                await self.ctx.append_failed(exc.sqlstate, f"daily:{job}")
                continue
            except (psycopg.Error, OSError) as exc:
                logs.log_event(log, "daily_job_failed", logging.ERROR, job=job,
                               error=type(exc).__name__)
                continue
            completed.append(job)
        return completed

    async def verify(self, today: dt.date) -> None:
        ctx = self.ctx
        async with ctx.pool.connection() as conn:
            result = await verify_chain_async(conn)
            async with conn.transaction():
                if result.ok:
                    await record_last_verify_async(conn, result, trigger="daily",
                                                   updated_by=ACTOR_SCHEDULER)
                else:
                    await record_integrity_failure_async(conn, result, trigger="daily",
                                                         chat_id=ctx.chat_id,
                                                         tenant_id=ctx.tenant_id)
                await retention.record_daily_job_async(conn, DAILY_JOB_VERIFY, today,
                                                       updated_by=ACTOR_SCHEDULER)
        if result.ok:
            logs.log_event(log, "ledger_verify_ok", logging.INFO,
                           entries_checked=result.entries_checked, head_seq=result.head_seq)
        else:
            logs.log_event(log, "ledger_integrity_failed", logging.ERROR,
                           first_break_seq=result.first_break_seq, trigger="daily")

    async def anchor(self, today: dt.date) -> None:
        ctx = self.ctx
        async with ctx.pool.connection() as conn:
            async with conn.transaction():
                result = await anchor_async(conn, actor_type="system", actor_id=ACTOR_ANCHOR,
                                            chat_id=ctx.chat_id, tenant_id=ctx.tenant_id)
                await retention.record_daily_job_async(conn, DAILY_JOB_ANCHOR, today,
                                                       updated_by=ACTOR_SCHEDULER)
            logs.log_event(log, "ledger_head_anchored", logging.INFO, seq=result.seq)
            await write_anchor_line_async(conn, ctx.paths.anchor_log, result)

    async def retention(self, today: dt.date) -> None:
        result = await retention.run_retention(
            self.ctx.pool, test_mode=self.ctx.test_mode,
            daily_job=(DAILY_JOB_RETENTION, today, ACTOR_SCHEDULER))
        logs.log_event(log, "retention_done", logging.INFO, **result.to_json())

    async def _retry_anchor_line(self, last_anchor: Any, today: dt.date) -> None:
        if not isinstance(last_anchor, dict) or last_anchor.get("log_written") is not False:
            return
        at = str(last_anchor.get("at", ""))
        if not at.startswith(today.isoformat()):
            return  # "retries at the next tick until it succeeds that day" (12.7)
        try:
            result = AnchorResult(int(last_anchor["seq"]), str(last_anchor["hash"]), at, None)
        except (KeyError, TypeError, ValueError):
            return
        async with self.ctx.pool.connection() as conn:
            await write_anchor_line_async(conn, self.ctx.paths.anchor_log, result)

    async def run(self, stop: asyncio.Event) -> None:
        with logs.task("daily_jobs"):
            while not stop.is_set():
                try:
                    await self.run_due()
                except (psycopg.Error, OSError) as exc:
                    logs.log_event(log, "daily_job_failed", logging.ERROR, job="check",
                                   error=type(exc).__name__)
                try:
                    await asyncio.wait_for(stop.wait(), self.interval)
                except TimeoutError:
                    pass
