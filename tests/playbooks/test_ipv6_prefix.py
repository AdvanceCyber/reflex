"""AT-068: IPv6 addresses share one proposal key per /64 (spec 10.3 checks 6 and 7)
[REQ-PB-010].
"""

from __future__ import annotations

import datetime as dt
import ipaddress

import pytest

from conftest import insert_run
from p1_support import GLOBAL_V6_NET, MACHINE_ENV, assert_unseeded, enable_p1, last_outcome, post
from reflex.domain.ip import srcip_key

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-068")]

NET = ipaddress.ip_network(GLOBAL_V6_NET)
A, B = str(NET[1]), str(NET[0xFFFF_0000_0000_0001])
OTHER = str(ipaddress.ip_network(f"{NET.network_address + (1 << 64)}/64")[5])


@pytest.fixture
async def m(make_machine):
    machine = await make_machine(env=MACHINE_ENV, pool_size=1)
    enable_p1(machine.db)
    assert_unseeded(A, B, OTHER)
    return machine


def test_srcip_key_is_the_64_for_ipv6_and_the_address_for_ipv4():
    assert srcip_key(A) == srcip_key(B) == GLOBAL_V6_NET
    assert srcip_key(OTHER) != GLOBAL_V6_NET
    assert srcip_key("45.77.10.1") == "45.77.10.1"
    assert srcip_key("::ffff:45.77.10.1") == "45.77.10.1"


async def test_two_addresses_in_one_64_give_one_proposal(m):
    await post(m, A)
    assert last_outcome(m)[0] == "proposal_created"
    await post(m, B)
    event, payload = last_outcome(m)
    assert (event, payload["reason"], payload["srcip"]) == ("proposal_skipped",
                                                            "already_in_flight", B)
    assert m.query("SELECT count(*) FROM reflex.runs")[0][0] == 1
    await post(m, OTHER)  # another /64 is another key
    assert last_outcome(m)[0] == "proposal_created"


async def test_cooldown_is_shared_by_the_64(m):
    now = m.query("SELECT now()")[0][0]
    with m.db.connect("app") as conn:
        insert_run(conn, "denied", srcip=A, srcip_key=GLOBAL_V6_NET,
                   created_at=now - dt.timedelta(hours=1),
                   updated_at=now - dt.timedelta(seconds=300))
    await post(m, B)
    event, payload = last_outcome(m)
    assert (event, payload["reason"]) == ("proposal_skipped", "cooldown")
