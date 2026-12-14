"""Ledger verify (spec 3.7, 5.8.1, 12.5) [REQ-LED-006, REQ-CISO-022].

:func:`verify_chain` reads ``ledger_head`` and then streams ``reflex.ledger``
by ``seq`` in batches of 5,000, all inside one ``REPEATABLE READ READ ONLY``
transaction so concurrent appends cannot show a torn chain. For each row it
checks, in order:

1. ``seq`` continuity (the first missing seq is the break);
2. the row is not beyond ``ledger_head.seq`` (a row written with the link
   guard disabled never advanced the head);
3. ``prev_hash`` equals the previous row's ``hash`` (genesis: 32 zero bytes);
4. ``hash`` recomputes from ``prev_hash`` and ``canonical``;
5. the parsed ``canonical`` equals the row's columns (the link guard's rules);
6. with anchors, the anchor hash at that seq equals the row's ``hash``.

After the last row, ``ledger_head`` must equal the last row, and any anchor
beyond the last row is a break (rows were removed from the tail). The first
break stops the scan.

Result JSON: ``{ok, entries_checked, head_seq, first_break_seq,
expected_hash, actual_hash}``; ``expected_hash`` is the value the chain (or
the anchor, or the head) says should be there and ``actual_hash`` the value
found, both lowercase hex or ``null`` where no such value exists. Exit code 0
when intact, 1 at a break (:func:`exit_code`). :func:`record_last_verify`
caches the result in ``settings.last_verify``; a failed result is recorded by
the caller's 12.5 integrity path together with the flags
(:func:`record_integrity_failure`).
"""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass
from typing import Any, Final

import psycopg
from psycopg.pq import TransactionStatus
from psycopg.rows import dict_row

from reflex.ledger.anchor import Anchor, anchors_by_seq
from reflex.ledger.canonical import (
    GENESIS_HASH,
    CanonicalError,
    canonical_object,
    canonicalise,
    column_mismatch,
    entry_hash,
    format_timestamp,
)

BATCH_SIZE: Final = 5000
VERIFY_TRIGGERS: Final = ("daily", "operator", "cli", "append_failure")
EXIT_INTACT: Final = 0
EXIT_BROKEN: Final = 1

_SNAPSHOT_SQL = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
_HEAD_SQL = (
    "SELECT seq, hash FROM reflex.ledger_head WHERE id = '00000000-0000-4000-8000-00000000c0de'"
)
_BATCH_SQL = (
    "SELECT seq, occurred_at, tenant_id, event_type, actor_type, actor_id, subject, payload,"
    " canonical, prev_hash, hash FROM reflex.ledger WHERE seq > %s ORDER BY seq LIMIT %s"
)
_RECORD_SQL = (
    "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
    " VALUES (NULL, 'last_verify', %s::jsonb, %s)"
    " ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value,"
    " updated_at = now(), updated_by = EXCLUDED.updated_by"
)
_NOW_SQL = "SELECT now()"


class VerifyBusy(RuntimeError):
    """verify_chain needs an idle connection: it opens its own snapshot transaction."""


@dataclass(frozen=True)
class VerifyResult:
    """The spec 3.7 verify output."""

    ok: bool
    entries_checked: int
    head_seq: int | None
    first_break_seq: int | None
    expected_hash: str | None
    actual_hash: str | None
    reason: str | None = None  # which check failed; not part of the JSON contract

    def to_json(self) -> dict[str, Any]:
        """The six-field object printed by ``reflex ledger verify``."""
        out = asdict(self)
        out.pop("reason")
        return out


def exit_code(result: VerifyResult) -> int:
    """0 when intact, 1 at the first break (spec 3.7)."""
    return EXIT_INTACT if result.ok else EXIT_BROKEN


def _hex(value: bytes | None) -> str | None:
    return None if value is None else bytes(value).hex()


class ChainChecker:
    """The row-by-row checks, independent of how rows are fetched."""

    def __init__(self, head: tuple[int, bytes] | None, anchors: Mapping[int, bytes]) -> None:
        self.head = head
        self.anchors = dict(anchors)
        self.expected_seq = 1
        self.prev = GENESIS_HASH
        self.checked = 0
        self.result: VerifyResult | None = None
        anchor0 = self.anchors.get(0)
        if anchor0 is not None and anchor0 != GENESIS_HASH:
            self._break(0, anchor0, GENESIS_HASH, "anchor_mismatch")

    @property
    def broken(self) -> bool:
        return self.result is not None

    def _break(self, seq: int, expected: bytes | None, actual: bytes | None, reason: str) -> None:
        self.result = VerifyResult(
            ok=False,
            entries_checked=self.checked,
            head_seq=None if self.head is None else self.head[0],
            first_break_seq=seq,
            expected_hash=_hex(expected),
            actual_hash=_hex(actual),
            reason=reason,
        )

    def feed(self, row: Mapping[str, Any]) -> bool:
        """Check one row; return ``False`` once the chain is broken."""
        if self.broken:
            return False
        seq = int(row["seq"])
        prev_hash, digest = bytes(row["prev_hash"]), bytes(row["hash"])
        canonical = row["canonical"]
        if seq != self.expected_seq:
            self._break(self.expected_seq, self.prev, prev_hash, "seq_gap")
            return False
        if self.head is not None and seq > self.head[0]:
            self._break(seq, None, digest, "beyond_head")
            return False
        if prev_hash != self.prev:
            self._break(seq, self.prev, prev_hash, "prev_hash")
            return False
        recomputed = entry_hash(prev_hash, canonical)
        if recomputed != digest:
            self._break(seq, recomputed, digest, "hash")
            return False
        mismatch = column_mismatch(canonical, row)
        if mismatch is not None:
            self._break(seq, _hash_from_columns(row), digest, f"column:{mismatch}")
            return False
        anchored = self.anchors.get(seq)
        if anchored is not None and anchored != digest:
            self._break(seq, anchored, digest, "anchor_mismatch")
            return False
        self.prev = digest
        self.expected_seq += 1
        self.checked += 1
        return True

    def finish(self) -> VerifyResult:
        if self.result is not None:
            return self.result
        last = self.expected_seq - 1
        if self.head is None:
            self._break(last + 1, None, None, "head_missing")
            return self.result  # type: ignore[return-value]
        head_seq, head_hash = self.head
        if head_seq == last and head_hash != self.prev:
            self._break(last, self.prev, head_hash, "head_hash")
        elif head_seq > last:
            self._break(last + 1, head_hash, None, "head_ahead")
        else:
            beyond = sorted(s for s in self.anchors if s > last)
            if beyond:
                self._break(last + 1, self.anchors[beyond[0]], None, "anchor_beyond_tail")
        if self.result is not None:
            return self.result
        return VerifyResult(
            ok=True,
            entries_checked=self.checked,
            head_seq=head_seq,
            first_break_seq=None,
            expected_hash=None,
            actual_hash=None,
        )


def _hash_from_columns(row: Mapping[str, Any]) -> bytes | None:
    """The hash an honest entry built from the row's columns would have, if it can be built."""
    try:
        obj = canonical_object(
            seq=int(row["seq"]),
            prev_hash=bytes(row["prev_hash"]),
            occurred_at=row["occurred_at"],
            tenant_id=row["tenant_id"],
            event_type=row["event_type"],
            actor_type=row["actor_type"],
            actor_id=row["actor_id"],
            subject=row["subject"],
            payload=row["payload"],
        )
        return entry_hash(bytes(row["prev_hash"]), canonicalise(obj))
    except (CanonicalError, TypeError, ValueError):
        return None


def _anchor_map(anchors: Mapping[int, Anchor] | Iterable[Anchor] | None) -> dict[int, bytes]:
    return anchors_by_seq(anchors)


def _check_batch_size(batch_size: int) -> int:
    if not isinstance(batch_size, int) or batch_size < 1:
        raise ValueError("batch_size must be a positive integer")
    return batch_size


def _head_tuple(row: tuple | None) -> tuple[int, bytes] | None:
    return None if row is None else (int(row[0]), bytes(row[1]))


def verify_chain(
    conn: psycopg.Connection,
    *,
    anchors: Mapping[int, Anchor] | Iterable[Anchor] | None = None,
    batch_size: int = BATCH_SIZE,
) -> VerifyResult:
    """Verify the whole chain (and the anchors, if given) on an idle connection."""
    batch_size = _check_batch_size(batch_size)
    anchor_map = _anchor_map(anchors)
    if conn.info.transaction_status != TransactionStatus.IDLE:
        raise VerifyBusy("verify_chain must start on an idle connection")
    with conn.transaction():
        conn.execute(_SNAPSHOT_SQL)
        checker = ChainChecker(_head_tuple(conn.execute(_HEAD_SQL).fetchone()), anchor_map)
        last = 0
        with conn.cursor(row_factory=dict_row) as cur:
            while not checker.broken:
                rows = cur.execute(_BATCH_SQL, (last, batch_size)).fetchall()
                for row in rows:
                    if not checker.feed(row):
                        break
                if len(rows) < batch_size:
                    break
                last = int(rows[-1]["seq"])
    return checker.finish()


async def verify_chain_async(
    conn: psycopg.AsyncConnection,
    *,
    anchors: Mapping[int, Anchor] | Iterable[Anchor] | None = None,
    batch_size: int = BATCH_SIZE,
) -> VerifyResult:
    """Asyncio form of :func:`verify_chain`."""
    batch_size = _check_batch_size(batch_size)
    anchor_map = _anchor_map(anchors)
    if conn.info.transaction_status != TransactionStatus.IDLE:
        raise VerifyBusy("verify_chain must start on an idle connection")
    async with conn.transaction():
        await conn.execute(_SNAPSHOT_SQL)
        head_cur = await conn.execute(_HEAD_SQL)
        checker = ChainChecker(_head_tuple(await head_cur.fetchone()), anchor_map)
        last = 0
        async with conn.cursor(row_factory=dict_row) as cur:
            while not checker.broken:
                await cur.execute(_BATCH_SQL, (last, batch_size))
                rows = await cur.fetchall()
                for row in rows:
                    if not checker.feed(row):
                        break
                if len(rows) < batch_size:
                    break
                last = int(rows[-1]["seq"])
    return checker.finish()


# --------------------------------------------------------------------------
# settings.last_verify (5.8.1)
# --------------------------------------------------------------------------
def last_verify_value(result: VerifyResult, *, trigger: str, verified_at: dt.datetime) -> dict:
    """The ``settings.last_verify`` object: the result plus ``verified_at`` and ``trigger``."""
    if trigger not in VERIFY_TRIGGERS:
        raise ValueError(f"unknown verify trigger {trigger!r}")
    value = result.to_json()
    value["verified_at"] = format_timestamp(verified_at)
    value["trigger"] = trigger
    return value


def _check_updated_by(updated_by: str) -> str:
    if not isinstance(updated_by, str) or not updated_by.strip():
        raise ValueError("updated_by must be a non-empty string")
    return updated_by


def record_last_verify(
    conn: psycopg.Connection, result: VerifyResult, *, trigger: str, updated_by: str
) -> dict:
    """Upsert ``settings.last_verify`` (in the caller's transaction, or autocommit)."""
    _check_updated_by(updated_by)
    now = conn.execute(_NOW_SQL).fetchone()[0]
    value = last_verify_value(result, trigger=trigger, verified_at=now)
    conn.execute(_RECORD_SQL, (json.dumps(value), updated_by))
    return value


INTEGRITY_ACTOR: Final = "system:integrity"
INTEGRITY_NOTICE: Final = (
    "Reflex notice: LEDGER VERIFY FAILED at seq {seq}. Act kill switch engaged; rollbacks continue."
)
NOTICE_PRIORITY: Final = 2
_FLAG_SQL = (
    "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
    " VALUES (NULL, %s, %s::jsonb, %s)"
    " ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value,"
    " updated_at = now(), updated_by = EXCLUDED.updated_by"
)
_NOTICE_SQL = (
    "INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id, desired_text, priority)"
    " VALUES (%s, 'notice', %s, %s, %s)"
)


def record_integrity_failure(
    conn: psycopg.Connection, result: VerifyResult, *, trigger: str, chat_id: int,
    tenant_id: str,
) -> dict:
    """The 12.5 steps 1 to 3 for a failed verify, in the caller's open transaction.

    ``settings.last_verify`` = the failing result; ``integrity_failed = true``
    and ``dispatch_enabled = false`` with ``updated_by 'system:integrity'``; one
    "Integrity failure" notice row at priority 2. No ledger entry is appended
    on this path (the chain is under suspicion; Appendix A, A-38).
    """
    if result.ok:
        raise ValueError("record_integrity_failure needs a failed verify result")
    if conn.info.transaction_status != TransactionStatus.INTRANS:
        raise VerifyBusy("record_integrity_failure must run inside an open transaction")
    value = record_last_verify(conn, result, trigger=trigger, updated_by=INTEGRITY_ACTOR)
    conn.execute(_FLAG_SQL, ("integrity_failed", "true", INTEGRITY_ACTOR))
    conn.execute(_FLAG_SQL, ("dispatch_enabled", "false", INTEGRITY_ACTOR))
    text = INTEGRITY_NOTICE.format(seq=result.first_break_seq)
    conn.execute(_NOTICE_SQL, (tenant_id, chat_id, text, NOTICE_PRIORITY))
    return value


async def record_last_verify_async(
    conn: psycopg.AsyncConnection, result: VerifyResult, *, trigger: str, updated_by: str
) -> dict:
    """Asyncio form of :func:`record_last_verify`."""
    _check_updated_by(updated_by)
    cur = await conn.execute(_NOW_SQL)
    now = (await cur.fetchone())[0]
    value = last_verify_value(result, trigger=trigger, verified_at=now)
    await conn.execute(_RECORD_SQL, (json.dumps(value), updated_by))
    return value


async def record_integrity_failure_async(
    conn: psycopg.AsyncConnection, result: VerifyResult, *, trigger: str, chat_id: int,
    tenant_id: str,
) -> dict:
    """Asyncio form of :func:`record_integrity_failure` (the worker's 03:00 job, WP-10)."""
    if result.ok:
        raise ValueError("record_integrity_failure needs a failed verify result")
    if conn.info.transaction_status != TransactionStatus.INTRANS:
        raise VerifyBusy("record_integrity_failure must run inside an open transaction")
    value = await record_last_verify_async(conn, result, trigger=trigger,
                                           updated_by=INTEGRITY_ACTOR)
    await conn.execute(_FLAG_SQL, ("integrity_failed", "true", INTEGRITY_ACTOR))
    await conn.execute(_FLAG_SQL, ("dispatch_enabled", "false", INTEGRITY_ACTOR))
    text = INTEGRITY_NOTICE.format(seq=result.first_break_seq)
    await conn.execute(_NOTICE_SQL, (tenant_id, chat_id, text, NOTICE_PRIORITY))
    return value


# --------------------------------------------------------------------------
# 12.5.1 ledger append failure (WP-10) [REQ-LED-003, REQ-OPS-010, REQ-DSP-005]
# --------------------------------------------------------------------------
APPEND_FAILURE_NOTICE: Final = (
    "Reflex notice: LEDGER APPEND FAILED ({sqlstate}). Act kill switch engaged;"
    " Reflex cannot record unblocks until repaired."
)
INTEGRITY_CHANNEL: Final = "reflex_integrity"
_SETTING_SQL = "SELECT value FROM reflex.settings WHERE tenant_id IS NULL AND key = %s FOR UPDATE"
_HEAD_SEQ_SQL = (
    "SELECT seq FROM reflex.ledger_head WHERE id = '00000000-0000-4000-8000-00000000c0de'"
)
_NOTIFY_SQL = "SELECT pg_notify(%s, %s)"
_SQLSTATE_CHARS: Final = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")


def clean_sqlstate(sqlstate: str | None) -> str:
    """A five-character SQLSTATE, or ``unknown`` (the value lands in a notice and a log line)."""
    if isinstance(sqlstate, str) and len(sqlstate) == 5 and set(sqlstate) <= _SQLSTATE_CHARS:
        return sqlstate
    return "unknown"


def append_failure_value(head_seq: int | None, sqlstate: str, now: dt.datetime) -> dict:
    """``settings.last_verify`` for the append-failure path: no chain was read, so no break seq."""
    result = VerifyResult(ok=False, entries_checked=0, head_seq=head_seq, first_break_seq=None,
                          expected_hash=None, actual_hash=None)
    value = last_verify_value(result, trigger="append_failure", verified_at=now)
    value["sqlstate"] = sqlstate
    return value


async def record_append_failure_async(
    conn: psycopg.AsyncConnection, sqlstate: str | None, *, chat_id: int, tenant_id: str,
) -> bool:
    """The 12.5 steps 1 to 3 for a failed ledger append (12.5.1 step 2), no ledger entry.

    Runs in the caller's open transaction, separate from the one that failed.
    Returns ``False`` (nothing written) when an earlier append failure already
    holds the flags, so a failure repeated every tick queues one notice, not
    one per tick.
    """
    if conn.info.transaction_status != TransactionStatus.INTRANS:
        raise VerifyBusy("record_append_failure must run inside an open transaction")
    state = clean_sqlstate(sqlstate)
    cur = await conn.execute(_SETTING_SQL, ("integrity_failed",))
    flag = await cur.fetchone()
    cur = await conn.execute(_SETTING_SQL, ("last_verify",))
    last = await cur.fetchone()
    if flag is not None and flag[0] is True and last is not None \
            and isinstance(last[0], dict) and last[0].get("trigger") == "append_failure":
        return False
    cur = await conn.execute(_HEAD_SEQ_SQL)
    head = await cur.fetchone()
    cur = await conn.execute(_NOW_SQL)
    now = (await cur.fetchone())[0]
    value = append_failure_value(None if head is None else int(head[0]), state, now)
    await conn.execute(_RECORD_SQL, (json.dumps(value), INTEGRITY_ACTOR))
    await conn.execute(_FLAG_SQL, ("integrity_failed", "true", INTEGRITY_ACTOR))
    await conn.execute(_FLAG_SQL, ("dispatch_enabled", "false", INTEGRITY_ACTOR))
    await conn.execute(_NOTICE_SQL, (tenant_id, chat_id,
                                     APPEND_FAILURE_NOTICE.format(sqlstate=state),
                                     NOTICE_PRIORITY))
    return True


def notify_append_failure_payload(sqlstate: str | None, context: str) -> str:
    """The ``NOTIFY reflex_integrity`` payload: ``{"sqlstate","context"}``."""
    return json.dumps({"sqlstate": clean_sqlstate(sqlstate), "context": context[:64]})


async def notify_append_failure_async(
    conn: psycopg.AsyncConnection, sqlstate: str | None, context: str,
) -> None:
    """Signal the worker (12.5.1 step 2) from a process that saw ``LedgerAppendError``.

    ``conn`` must be outside the failed transaction; in autocommit or a fresh
    transaction the notification is delivered at commit.
    """
    await conn.execute(_NOTIFY_SQL, (INTEGRITY_CHANNEL,
                                     notify_append_failure_payload(sqlstate, context)))
