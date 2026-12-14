"""AT-004: incident grouping with frozen database time (spec 5.4.4 steps 1-4, 13.1).

[REQ-INTAKE-005] An alert joins the open incident of the same (tenant, srcip),
or without a valid srcip the same (tenant, rule.id, agent.id), whose
``last_seen`` is within 900 s of the transaction time; otherwise a new
incident opens. Time is pinned through the test-only GUC ``reflex.test_now``
(``REFLEX_TEST_MODE=1``); one test proves the GUC is ignored without test mode.
"""

from __future__ import annotations

import copy
import datetime as dt
import itertools

import pytest

from conftest import load_alert
from reflex.services import clock

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-004")]

T0 = dt.datetime(2026, 12, 13, 15, 10, 0, tzinfo=dt.UTC)
_ids = itertools.count(1)

WITH_SRCIP = "sshd_bruteforce_5763.json"
WITHOUT_SRCIP = "manager_syscheck_550.json"


def _alert(name: str, **changes) -> dict:
    alert = load_alert(name)
    alert = copy.deepcopy(alert)
    alert["id"] = f"1797180000.{next(_ids)}"
    for dotted, value in changes.items():
        parent = alert
        *path, last = dotted.split("__")
        for part in path:
            parent = parent[part]
        parent[last] = value
    return alert


async def _post_at(machine, when: dt.datetime, alert: dict) -> dict:
    await machine.freeze(when)
    resp = await machine.post(alert)
    assert resp.status_code == 202, resp.text
    return resp.json()


@pytest.fixture
async def frozen(make_machine):
    return await make_machine(pool_size=1)


@pytest.mark.parametrize("name", [WITH_SRCIP, WITHOUT_SRCIP])
@pytest.mark.parametrize(("offset", "attaches"), [(899, True), (900, True), (901, False)])
async def test_window(frozen, name, offset, attaches):
    first = await _post_at(frozen, T0, _alert(name))
    second = await _post_at(frozen, T0 + dt.timedelta(seconds=offset), _alert(name))
    assert (second["incident_id"] == first["incident_id"]) is attaches
    incidents = frozen.query(
        "SELECT id::text, first_seen, last_seen, alert_count FROM reflex.incidents"
        " ORDER BY first_seen")
    if attaches:
        assert incidents == [(first["incident_id"], T0, T0 + dt.timedelta(seconds=offset), 2)]
    else:
        later = T0 + dt.timedelta(seconds=offset)
        assert incidents == [(first["incident_id"], T0, T0, 1),
                             (second["incident_id"], later, later, 1)]
    opened = frozen.query(
        "SELECT count(*) FROM reflex.ledger WHERE event_type = 'incident_opened'")[0][0]
    assert opened == (1 if attaches else 2)


async def test_window_is_measured_from_last_seen(frozen):
    """Each attach moves last_seen, so a chain of 899 s steps stays one incident."""
    ids = set()
    for step in range(4):
        ids.add((await _post_at(frozen, T0 + dt.timedelta(seconds=899 * step),
                                _alert(WITH_SRCIP)))["incident_id"])
    assert len(ids) == 1
    ((count, last_seen),) = frozen.query("SELECT alert_count, last_seen FROM reflex.incidents")
    assert (count, last_seen) == (4, T0 + dt.timedelta(seconds=899 * 3))


async def test_received_at_is_database_time(frozen):
    await _post_at(frozen, T0, _alert(WITH_SRCIP))
    ((received_at,),) = frozen.query("SELECT received_at FROM reflex.alerts")
    assert received_at == T0


async def test_attach_updates_counters(frozen):
    a = await _post_at(frozen, T0, _alert(WITH_SRCIP, rule__level=10))
    b = await _post_at(frozen, T0 + dt.timedelta(seconds=10),
                       _alert(WITH_SRCIP, rule__level=13, rule__id="5712",
                              agent__id="012", agent__name="web-02"))
    c = await _post_at(frozen, T0 + dt.timedelta(seconds=20),
                       _alert(WITH_SRCIP, rule__level=11))
    assert a["incident_id"] == b["incident_id"] == c["incident_id"]
    ((count, level, rules, agents, group_type, srcip),) = frozen.query(
        "SELECT alert_count, max_level, rule_ids, agent_ids, group_key_type, host(srcip)"
        " FROM reflex.incidents")
    assert (count, level, rules, agents) == (3, 13, ["5763", "5712"], ["011", "012"])
    assert (group_type, srcip) == ("srcip", "203.0.113.77")


async def test_different_keys_open_different_incidents(frozen):
    a = await _post_at(frozen, T0, _alert(WITH_SRCIP))
    b = await _post_at(frozen, T0, _alert(WITH_SRCIP, data__srcip="203.0.113.78"))
    c = await _post_at(frozen, T0, _alert(WITHOUT_SRCIP))
    d = await _post_at(frozen, T0, _alert(WITHOUT_SRCIP, rule__id="554"))
    e = await _post_at(frozen, T0, _alert(WITHOUT_SRCIP, agent__id="011"))
    assert len({x["incident_id"] for x in (a, b, c, d, e)}) == 5
    keys = frozen.query(
        "SELECT payload->>'group_key' FROM reflex.ledger WHERE event_type = 'incident_opened'"
        " ORDER BY seq")
    assert [k for (k,) in keys] == [
        "srcip:203.0.113.77", "srcip:203.0.113.78", "rule_agent:550|000",
        "rule_agent:554|000", "rule_agent:550|011"]


async def test_invalid_srcip_groups_on_rule_and_agent(frozen):
    a = await _post_at(frozen, T0, _alert(WITH_SRCIP, data__srcip="host.example"))
    b = await _post_at(frozen, T0 + dt.timedelta(seconds=60),
                       _alert(WITH_SRCIP, data__srcip="1.1.1.1;id"))
    assert a["incident_id"] == b["incident_id"]
    ((group_type, key),) = frozen.query(
        "SELECT group_key_type, rule_agent_key FROM reflex.incidents")
    assert (group_type, key) == ("rule_agent", "5763|011")


async def test_closed_incident_is_not_reused(frozen):
    a = await _post_at(frozen, T0, _alert(WITH_SRCIP))
    with frozen.db.connect("super") as conn:
        conn.execute("UPDATE reflex.incidents SET status = 'closed', closed_at = %s,"
                     " close_reason = 'idle_24h'", (T0,))
    b = await _post_at(frozen, T0 + dt.timedelta(seconds=5), _alert(WITH_SRCIP))
    assert b["incident_id"] != a["incident_id"]


async def test_newest_open_incident_wins(frozen):
    """Two open incidents of one key inside the window: the newest last_seen gets the alert."""
    old = await _post_at(frozen, T0, _alert(WITH_SRCIP))
    with frozen.db.connect("super") as conn:
        conn.execute(
            "INSERT INTO reflex.incidents (tenant_id, group_key_type, srcip, first_seen,"
            " last_seen, alert_count, max_level) SELECT tenant_id, 'srcip', srcip, %s, %s, 0, 0"
            " FROM reflex.incidents", (T0 + dt.timedelta(seconds=100),
                                       T0 + dt.timedelta(seconds=100)))
    new = await _post_at(frozen, T0 + dt.timedelta(seconds=200), _alert(WITH_SRCIP))
    assert new["incident_id"] != old["incident_id"]
    ((count,),) = frozen.query("SELECT alert_count FROM reflex.incidents WHERE id = %s",
                               (old["incident_id"],))
    assert count == 1


async def test_guc_is_ignored_without_test_mode(make_machine):
    """13.1: the frozen-time GUC is unreachable when REFLEX_TEST_MODE is unset."""
    assert clock.now_text(False) == "now()"
    assert "reflex.test_now" in clock.now_text(True)
    machine = await make_machine(pool_size=1, test_mode=False)
    assert machine.ctx.settings.test_mode is False
    await machine.freeze(T0)
    await machine.post(_alert(WITH_SRCIP))
    ((received_at, real_now),) = machine.query("SELECT received_at, now() FROM reflex.alerts")
    assert received_at != T0
    assert abs((real_now - received_at).total_seconds()) < 60
