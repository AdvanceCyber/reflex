"""Database time for state timers, with the test-only frozen-time GUC (spec 0, 13.1).

Every timer compares against database time (spec 0) `[REQ-APR-001,
REQ-CISO-005]`. Production SQL uses ``now()``. Test builds
(``REFLEX_TEST_MODE=1``, :attr:`reflex.config.Settings.test_mode`) read the
session GUC ``reflex.test_now`` first, so time-frozen tests (AT-004 and later)
can pin the transaction time with
``SELECT set_config('reflex.test_now', '<timestamptz>', false)``. With test
mode off the GUC is never read: :func:`now_sql` returns plain ``now()``.
"""

from __future__ import annotations

import json
from typing import Final

from psycopg import sql

from reflex.constants import (
    ACTOR_CLOCK,
    CLOCK_BACKWARD_STEP_S,
    CLOCK_FORWARD_STEP_S,
    EV_CONFIG_CHANGED,
)
from reflex.ledger.append import append_events_async
from reflex.ledger.canonical import format_timestamp
from reflex.ledger.events import Event

TEST_NOW_GUC: Final = "reflex.test_now"

_PRODUCTION_NOW: Final = "now()"
_TEST_NOW: Final = (
    "coalesce(nullif(pg_catalog.current_setting('reflex.test_now', true), '')"
    "::timestamptz, now())"
)


def now_text(test_mode: bool) -> str:
    """The SQL expression for the transaction's database time."""
    return _TEST_NOW if test_mode else _PRODUCTION_NOW


def now_sql(test_mode: bool) -> sql.SQL:
    """:func:`now_text` as a composable for :mod:`psycopg.sql` queries."""
    return sql.SQL(now_text(test_mode))


# --------------------------------------------------------------------------
# Wall-clock reads and clock sanity (spec 10.5) [REQ-CISO-033, REQ-SEC-014] (WP-10)
# --------------------------------------------------------------------------
_PRODUCTION_CLOCK: Final = "clock_timestamp()"
_TEST_CLOCK: Final = (
    "coalesce(nullif(pg_catalog.current_setting('reflex.test_now', true), '')"
    "::timestamptz, clock_timestamp())"
)


def clock_text(test_mode: bool) -> str:
    """The SQL expression for the statement-time ``clock_timestamp()`` (frozen in tests)."""
    return _TEST_CLOCK if test_mode else _PRODUCTION_CLOCK


def clock_sql(test_mode: bool) -> sql.SQL:
    """:func:`clock_text` as a composable."""
    return sql.SQL(clock_text(test_mode))


async def db_now_async(conn, test_mode: bool):
    """Database time ``now()`` (the frozen GUC in test builds) on an async connection."""
    cur = await conn.execute(sql.SQL("SELECT {}").format(now_sql(test_mode)))
    return (await cur.fetchone())[0]


def db_now(conn, test_mode: bool):
    """Synchronous form of :func:`db_now_async`."""
    return conn.execute(sql.SQL("SELECT {}").format(now_sql(test_mode))).fetchone()[0]


CLOCK_STEP_NOTICE: Final = (
    "Reflex notice: clock step of {skew} s detected. Act kill switch engaged."
)
_CLOCK_LAST_SQL: Final = (
    "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
    " VALUES (NULL, 'clock_last', %s::jsonb, %s)"
    " ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value,"
    " updated_at = now(), updated_by = EXCLUDED.updated_by"
)
_SWITCH_LOCK_SQL: Final = (
    "SELECT value FROM reflex.settings WHERE tenant_id IS NULL AND key = 'dispatch_enabled'"
    " FOR UPDATE"
)
_SWITCH_OFF_SQL: Final = (
    "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
    " VALUES (NULL, 'dispatch_enabled', 'false'::jsonb, %s)"
    " ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value,"
    " updated_at = now(), updated_by = EXCLUDED.updated_by"
)
_NOTICE_SQL: Final = (
    "INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id, desired_text, priority)"
    " VALUES (%s, 'notice', %s, %s, 2)"
)


def classify_skew(skew_s: float) -> str | None:
    """``"backward"`` below −5 s, ``"forward"`` above 120 s, else ``None`` (bounds do not trip)."""
    if skew_s < CLOCK_BACKWARD_STEP_S:
        return "backward"
    if skew_s > CLOCK_FORWARD_STEP_S:
        return "forward"
    return None


def format_skew(skew_s: float) -> str:
    """``<±n>`` with whole seconds, as the notice and the ledger note print it."""
    return f"{skew_s:+.0f}"


class ClockSanity:
    """The per-process tick-to-tick comparison of database and monotonic time (10.5).

    The previous pair lives in memory; ``settings.clock_last`` records the
    database half with this process's ``mono_boot_id``. A new process (new
    ``boot_id``) records a fresh baseline and compares nothing on its first
    observation, however old the stored value is.
    """

    def __init__(self, boot_id: str) -> None:
        self.boot_id = boot_id
        self._prev: tuple[object, float] | None = None

    def observe(self, db_time, mono: float) -> float | None:
        """Record ``(db_time, mono)``; return the skew in seconds against the previous pair."""
        prev, self._prev = self._prev, (db_time, mono)
        if prev is None:
            return None
        d_db = (db_time - prev[0]).total_seconds()
        d_mono = mono - prev[1]
        return d_db - d_mono

    def clock_last_value(self, db_time) -> dict:
        return {"db": format_timestamp(db_time), "mono_boot_id": self.boot_id}


async def record_clock_last_async(conn, value: dict, *, updated_by: str) -> None:
    """Upsert ``settings.clock_last``."""
    await conn.execute(_CLOCK_LAST_SQL, (json.dumps(value), updated_by))


async def engage_clock_step_async(conn, skew_s: float, *, chat_id: int, tenant_id: str) -> bool:
    """10.5 step handling in the caller's open transaction; ``True`` if the switch went off.

    With the act kill switch on: ``dispatch_enabled = false``, one ledger
    ``config_changed {setting "dispatch_enabled", old "true", new "false",
    note "clock step <±n> s"}`` (actor ``system:clock``) and the 6.7 notice.
    With the switch already off nothing is written (QA CK-03, CK-06).
    """
    cur = await conn.execute(_SWITCH_LOCK_SQL)
    row = await cur.fetchone()
    if row is None or row[0] is not True:
        return False
    skew = format_skew(skew_s)
    await conn.execute(_SWITCH_OFF_SQL, (ACTOR_CLOCK,))
    await conn.execute(_NOTICE_SQL, (tenant_id, chat_id, CLOCK_STEP_NOTICE.format(skew=skew)))
    await append_events_async(conn, Event(
        event_type=EV_CONFIG_CHANGED, tenant_id=tenant_id, actor_type="system",
        actor_id=ACTOR_CLOCK,
        payload={"setting": "dispatch_enabled", "old": "true", "new": "false",
                 "note": f"clock step {skew} s"},
    ))
    return True
