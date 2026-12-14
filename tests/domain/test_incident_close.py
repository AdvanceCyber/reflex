"""AT-067: an incident idle for 24 h with no live run is closed once, with one
``incident_closed`` (spec 4.3, 12.4) [REQ-INTAKE-009].

Database time is frozen through ``reflex.test_now``; the scheduler step runs as
``reflex_app``. A run blocks the close unless it is terminal (4.1): denied,
expired, dispatch_blocked, dispatch_failed, rolled_back, or failed with empty
``affected_agents``.
"""

from __future__ import annotations

import asyncio
import datetime as dt

import pytest

from conftest import insert_run
from reflex.constants import TENANT_ZERO_ID
from reflex.ledger.verify import verify_chain
from reflex.worker.scheduler import Scheduler, step_close_idle_incidents

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-067")]


def _incident(harness, srcip: str, last_seen, alert_count: int = 3) -> str:
    with harness.db.connect("app") as conn:
        return str(conn.execute(
            "INSERT INTO reflex.incidents (tenant_id, group_key_type, srcip, first_seen,"
            " last_seen, alert_count, max_level) VALUES (%s, 'srcip', %s, %s, %s, %s, 12)"
            " RETURNING id", (TENANT_ZERO_ID, srcip, last_seen, last_seen, alert_count)
        ).fetchone()[0])


def _status(harness, incident_id: str) -> tuple:
    return harness.query("SELECT status, close_reason, closed_at FROM reflex.incidents"
                         " WHERE id = %s", (incident_id,))[0]


async def test_idle_24h_plus_1min_closed_once(worker):
    now = worker.db_now()
    idle = _incident(worker, "203.0.113.90", now - dt.timedelta(hours=24, minutes=1))
    fresh = _incident(worker, "203.0.113.91", now - dt.timedelta(hours=23, minutes=59))
    await worker.freeze(now)
    await Scheduler(worker.ctx).tick()
    await Scheduler(worker.ctx).tick()
    status, reason, closed_at = _status(worker, idle)
    assert (status, reason, closed_at) == ("closed", "idle_24h", now)
    assert _status(worker, fresh)[0] == "open"
    (event,) = worker.events("incident_closed")
    _seq, _t, actor_type, actor_id, subject, payload = event
    assert (actor_type, actor_id) == ("system", "system:scheduler")
    assert subject == {"incident_id": idle}
    assert payload == {"reason": "idle_24h", "alert_count": 3}

    # Exactly 24 h is not yet idle ("last_seen < now() − 24 h").
    await worker.freeze(now + dt.timedelta(minutes=1))
    await step_close_idle_incidents(worker.ctx)
    assert _status(worker, fresh)[0] == "open"
    await worker.freeze(now + dt.timedelta(minutes=1, microseconds=1))
    await step_close_idle_incidents(worker.ctx)
    assert _status(worker, fresh)[0] == "closed"
    assert len(worker.events("incident_closed")) == 2
    with worker.db.connect("app") as conn:
        assert verify_chain(conn).ok


@pytest.mark.parametrize(("state", "affected", "closes"), [
    ("proposed", ("013",), False),
    ("active", ("013",), False),
    ("callback_timeout", ("013",), False),
    ("rollback_failed", ("013",), False),
    ("failed", ("013",), False),
    ("failed", (), True),
    ("denied", ("013",), True),
    ("expired", ("013",), True),
    ("dispatch_blocked", ("013",), True),
    ("dispatch_failed", ("013",), True),
    ("rolled_back", ("013",), True),
], ids=lambda v: str(v))
async def test_live_runs_keep_the_incident_open(worker, state, affected, closes):
    now = worker.db_now()
    with worker.db.connect("app") as conn:
        run_id = insert_run(conn, state, srcip="203.0.113.92", affected_agents=affected)
        incident_id = str(conn.execute("SELECT incident_id FROM reflex.runs WHERE id = %s",
                                       (run_id,)).fetchone()[0])
    worker.execute("UPDATE reflex.incidents SET last_seen = %s WHERE id = %s",
                   (now - dt.timedelta(hours=25), incident_id))
    await worker.freeze(now)
    await step_close_idle_incidents(worker.ctx)
    assert (_status(worker, incident_id)[0] == "closed") is closes
    assert len(worker.events("incident_closed")) == (1 if closes else 0)


async def test_two_schedulers_close_an_incident_once(make_worker):
    first, second = await make_worker(), await make_worker()
    now = first.db_now()
    ids = [_incident(first, f"203.0.113.{100 + i}", now - dt.timedelta(days=2))
           for i in range(5)]
    await asyncio.gather(step_close_idle_incidents(first.ctx),
                         step_close_idle_incidents(second.ctx))
    assert sorted(e[4]["incident_id"] for e in first.events("incident_closed")) == sorted(ids)
