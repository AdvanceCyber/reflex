"""``reflex stats --days N`` (spec 12.8, Appendix A A-46) [REQ-OPS-012].

Every figure is one SQL aggregate over the window ``[now() − N days, now()]``
in database time, all read in one ``REPEATABLE READ READ ONLY`` snapshot with
the same window start, so the figures agree with each other and with a direct
SQL count over the same window (AT-066):

=============================  ==========================================================
``alerts``                     ``reflex.alerts`` with ``received_at`` in the window
``incidents``                  ``reflex.incidents`` with ``created_at`` in the window
``incidents_with_srcip``       those incidents grouped by source address (``srcip`` set)
``proposals``                  ``reflex.runs`` (each run is one proposal) created in the window
``skips_by_reason``            ``proposal_skipped`` ledger entries by ``payload.reason``
                               (every REQ-PB-003 reason listed, zero included)
``decisions_by_outcome``       ``reflex.decisions`` by ``outcome``, ``channel 'system'``
                               rows excluded (A-46: no person decided those)
``expired_ratio``              expired ÷ decided-or-expired approvals created in the window
                               (``null`` when none)
``median_time_to_decision_s``  median ``decided_at − created_at`` of approvals approved or
                               denied by a person (``decided_channel`` not ``system``)
=============================  ==========================================================
"""

from __future__ import annotations

import datetime as dt
from typing import Any, Final

import psycopg
from psycopg import sql

from reflex.constants import (
    CHANNEL_SYSTEM,
    DECISION_OUTCOMES,
    EV_PROPOSAL_SKIPPED,
    PROPOSAL_SKIP_REASONS,
)
from reflex.ledger.canonical import format_timestamp
from reflex.services.clock import now_sql

DAYS_MIN: Final = 1
DAYS_MAX: Final = 3650
RATIO_DIGITS: Final = 4

_SNAPSHOT_SQL: Final = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"

ALERTS_SQL: Final = "SELECT count(*) FROM reflex.alerts WHERE received_at >= %(since)s"
INCIDENTS_SQL: Final = "SELECT count(*) FROM reflex.incidents WHERE created_at >= %(since)s"
INCIDENTS_SRCIP_SQL: Final = (
    "SELECT count(*) FROM reflex.incidents WHERE created_at >= %(since)s AND srcip IS NOT NULL"
)
PROPOSALS_SQL: Final = "SELECT count(*) FROM reflex.runs WHERE created_at >= %(since)s"
SKIPS_SQL: Final = (
    "SELECT payload->>'reason', count(*) FROM reflex.ledger"
    " WHERE event_type = %(event)s AND occurred_at >= %(since)s GROUP BY 1"
)
DECISIONS_SQL: Final = (
    "SELECT outcome, count(*) FROM reflex.decisions"
    " WHERE channel <> %(system)s AND decided_at >= %(since)s GROUP BY 1"
)
EXPIRED_RATIO_SQL: Final = (
    "SELECT count(*) FILTER (WHERE status = 'expired')::numeric"
    " / nullif(count(*) FILTER (WHERE status <> 'pending'), 0)"
    " FROM reflex.approvals WHERE created_at >= %(since)s"
)
MEDIAN_DECISION_SQL: Final = (
    "SELECT percentile_cont(0.5) WITHIN GROUP"
    " (ORDER BY extract(epoch FROM decided_at - created_at))"
    " FROM reflex.approvals WHERE created_at >= %(since)s"
    " AND status IN ('approved', 'denied') AND decided_channel IS DISTINCT FROM %(system)s"
)


class StatsError(ValueError):
    """The window is out of range."""


def check_days(days: int) -> int:
    if isinstance(days, bool) or not isinstance(days, int) or not DAYS_MIN <= days <= DAYS_MAX:
        raise StatsError(f"--days must be an integer from {DAYS_MIN} to {DAYS_MAX}")
    return days


def _window_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL("SELECT {now}, {now} - make_interval(days => %s)").format(
        now=now_sql(test_mode)
    )


def _scalar(conn: psycopg.Connection, query: str, params: dict[str, Any]) -> Any:
    return conn.execute(query, params).fetchone()[0]


def collect(conn: psycopg.Connection, *, days: int, test_mode: bool) -> dict[str, Any]:
    """Compute the stats over the last ``days`` days on an idle connection."""
    days = check_days(days)
    with conn.transaction():
        conn.execute(_SNAPSHOT_SQL)
        now, since = conn.execute(_window_sql(test_mode), (days,)).fetchone()
        params: dict[str, Any] = {"since": since, "event": EV_PROPOSAL_SKIPPED,
                                  "system": CHANNEL_SYSTEM}
        alerts = _scalar(conn, ALERTS_SQL, params)
        incidents = _scalar(conn, INCIDENTS_SQL, params)
        incidents_srcip = _scalar(conn, INCIDENTS_SRCIP_SQL, params)
        proposals = _scalar(conn, PROPOSALS_SQL, params)
        skips = dict(conn.execute(SKIPS_SQL, params).fetchall())
        decisions = dict(conn.execute(DECISIONS_SQL, params).fetchall())
        ratio = _scalar(conn, EXPIRED_RATIO_SQL, params)
        median = _scalar(conn, MEDIAN_DECISION_SQL, params)
    return build(now=now, since=since, days=days, alerts=alerts, incidents=incidents,
                 incidents_srcip=incidents_srcip, proposals=proposals, skips=skips,
                 decisions=decisions, ratio=ratio, median=median)


def build(*, now: dt.datetime, since: dt.datetime, days: int, alerts: int, incidents: int,
          incidents_srcip: int, proposals: int, skips: dict[str, int],
          decisions: dict[str, int], ratio: Any, median: Any) -> dict[str, Any]:
    """The printed object; every listed reason and outcome appears, zero included."""
    skip_counts = {reason: int(skips.get(reason, 0)) for reason in PROPOSAL_SKIP_REASONS}
    # A reason outside the catalogue cannot pass the event schema; keep it visible anyway.
    for reason, count in sorted(skips.items(), key=lambda kv: str(kv[0])):
        if reason not in skip_counts:
            skip_counts[str(reason)] = int(count)
    return {
        "days": days,
        "since": format_timestamp(since),
        "generated_at": format_timestamp(now),
        "alerts": int(alerts),
        "incidents": int(incidents),
        "incidents_with_srcip": int(incidents_srcip),
        "proposals": int(proposals),
        "skips_by_reason": skip_counts,
        "decisions_by_outcome": {o: int(decisions.get(o, 0)) for o in DECISION_OUTCOMES},
        "expired_ratio": None if ratio is None else round(float(ratio), RATIO_DIGITS),
        "median_time_to_decision_s": None if median is None else round(float(median), 3),
    }
