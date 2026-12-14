"""``reflex.services.incidents`` called directly (spec 5.4.4 steps 3 and 4, 4.3) [REQ-INTAKE-005, REQ-INTAKE-009].

AT-004 (``test_grouping.py``) proves grouping end to end through intake; these cases pin the module's
own contract: lookup inside and outside the 900 s window, the two key kinds, tenant isolation, the
counter and array updates of ``attach_alert`` and the idle close of one incident.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import uuid

import psycopg
import pytest

from reflex.constants import INCIDENT_IDLE_CLOSE_S, TENANT_ZERO_ID
from reflex.services.grouping import group_key
from reflex.services.incidents import (
    INCIDENT_GROUPING_WINDOW_S,
    attach_alert,
    close_idle_one,
    find_open_for_update,
    find_or_open,
)

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-004")]

T0 = dt.datetime(2026, 12, 13, 15, 0, 0, tzinfo=dt.UTC)
SRC = group_key(ipaddress.ip_address("203.0.113.7"), "5763", "013")
RULE_AGENT = group_key(None, "550", "000")


@pytest.fixture
async def conn(db):
    c = await psycopg.AsyncConnection.connect(db.conninfo("app"), autocommit=False)
    yield c
    await c.rollback()
    await c.close()


async def _row(conn, incident_id):
    cur = await conn.execute(
        "SELECT alert_count, max_level, first_seen, last_seen, rule_ids, agent_ids, status"
        " FROM reflex.incidents WHERE id = %s", (incident_id,))
    return await cur.fetchone()


@pytest.mark.parametrize("key", [SRC, RULE_AGENT], ids=["srcip", "rule_agent"])
async def test_find_or_open_attaches_inside_the_window_only(conn, key):
    first = await find_or_open(conn, TENANT_ZERO_ID, key, T0, 10)
    assert first.opened
    await attach_alert(conn, first.id, received_at=T0, level=10, rule_id="5763", agent_id="013")
    edge = T0 + dt.timedelta(seconds=INCIDENT_GROUPING_WINDOW_S)
    same = await find_or_open(conn, TENANT_ZERO_ID, key, edge, 10)
    assert same.id == first.id and not same.opened
    later = await find_or_open(conn, TENANT_ZERO_ID, key, edge + dt.timedelta(seconds=1), 10)
    assert later.opened and later.id != first.id


async def test_keys_do_not_cross(conn):
    a = await find_or_open(conn, TENANT_ZERO_ID, SRC, T0, 10)
    b = await find_or_open(conn, TENANT_ZERO_ID, RULE_AGENT, T0, 10)
    c = await find_or_open(conn, TENANT_ZERO_ID, group_key(ipaddress.ip_address("203.0.113.8"), "5763", "013"),
                           T0, 10)
    assert len({a.id, b.id, c.id}) == 3


async def test_other_tenant_is_never_found(conn):
    await find_or_open(conn, TENANT_ZERO_ID, SRC, T0, 10)
    assert await find_open_for_update(conn, str(uuid.uuid4()), SRC, T0) is None


async def test_attach_alert_updates_counters_and_sets(conn):
    ref = await find_or_open(conn, TENANT_ZERO_ID, SRC, T0, 10)
    await attach_alert(conn, ref.id, received_at=T0, level=10, rule_id="5763", agent_id="013")
    await attach_alert(conn, ref.id, received_at=T0 + dt.timedelta(seconds=30), level=12, rule_id="5763",
                       agent_id="013")
    await attach_alert(conn, ref.id, received_at=T0 + dt.timedelta(seconds=60), level=11, rule_id="5712",
                       agent_id="002")
    count, max_level, first_seen, last_seen, rule_ids, agent_ids, status = await _row(conn, ref.id)
    assert (count, max_level, status) == (3, 12, "open")
    assert first_seen == T0 and last_seen == T0 + dt.timedelta(seconds=60)
    assert rule_ids == ["5763", "5712"] and agent_ids == ["013", "002"]


async def test_close_idle_one_closes_an_idle_incident_once(conn):
    old = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=INCIDENT_IDLE_CLOSE_S + 3600)
    ref = await find_or_open(conn, TENANT_ZERO_ID, SRC, old, 10)
    await attach_alert(conn, ref.id, received_at=old, level=10, rule_id="5763", agent_id="013")
    assert await close_idle_one(conn, ref.id, test_mode=False) is True
    assert (await _row(conn, ref.id))[-1] == "closed"
    assert await close_idle_one(conn, ref.id, test_mode=False) is False
    cur = await conn.execute("SELECT count(*) FROM reflex.ledger WHERE event_type = 'incident_closed'"
                             " AND subject->>'incident_id' = %s", (str(ref.id),))
    assert (await cur.fetchone())[0] == 1


async def test_close_idle_one_leaves_a_recent_incident_open(conn):
    recent = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=60)
    ref = await find_or_open(conn, TENANT_ZERO_ID, SRC, recent, 10)
    assert await close_idle_one(conn, ref.id, test_mode=False) is False
    assert (await _row(conn, ref.id))[-1] == "open"
