"""``reflex.web.routes_machine`` route contract (spec 5.2, 5.4.2, 5.5.5) [REQ-INTAKE-001, REQ-SEC-003, REQ-CISO-018].

The detailed intake and engine cases are in ``test_intake_auth.py``, ``tests/integration`` and
``tests/engine``; these pin the module's route table and its first-check responses: the three machine
routes exist and nothing else is served, a missing intake header is 401 before any database access,
a missing engine bearer is 401 with ``WWW-Authenticate: Bearer``, an oversized engine body is 413, and
none of these writes a row or a ledger event.
"""

from __future__ import annotations

import pytest

from reflex.crypto import intake_mac
from reflex.web import routes_machine

pytestmark = [pytest.mark.anyio]


def test_router_serves_exactly_the_three_machine_routes():
    routes = sorted((r.path, tuple(sorted(r.methods))) for r in routes_machine.router.routes)
    assert routes == sorted([(intake_mac.INTAKE_PATH, ("POST",)), (routes_machine.CLAIM_PATH, ("POST",)),
                             (routes_machine.CALLBACK_PATH, ("POST",))])
    assert routes_machine.INTAKE_BODY_LIMIT == 262_144 and routes_machine.ENGINE_BODY_LIMIT == 16_384


@pytest.mark.parametrize("missing", [routes_machine.HEADER_KEY_ID, routes_machine.HEADER_TIMESTAMP,
                                     routes_machine.HEADER_SIGNATURE])
async def test_intake_without_a_header_is_401_and_writes_nothing(machine, missing):
    before = machine.counts()
    body = b'{"id":"1"}'
    headers = {k: v for k, v in machine.headers(body).items() if k.lower() != missing}
    resp = await machine.post(body, headers=headers)
    assert resp.status_code == 401
    assert machine.counts() == before


@pytest.mark.parametrize("path", [routes_machine.CLAIM_PATH, routes_machine.CALLBACK_PATH])
async def test_engine_without_bearer_is_401_with_challenge(machine, path):
    before = machine.counts()
    resp = await machine.client.post(path, content=b"{}", headers={"Content-Type": "application/json"})
    assert resp.status_code == 401
    assert resp.headers.get("www-authenticate") == "Bearer"
    assert machine.counts() == before


@pytest.mark.parametrize("path", [routes_machine.CLAIM_PATH, routes_machine.CALLBACK_PATH])
async def test_engine_oversized_body_is_413(machine, path):
    resp = await machine.client.post(path, content=b"x" * (routes_machine.ENGINE_BODY_LIMIT + 1),
                                     headers={"Authorization": "Bearer a.b.c"})
    assert resp.status_code == 413


@pytest.mark.parametrize("path", [routes_machine.CLAIM_PATH, routes_machine.CALLBACK_PATH])
async def test_engine_garbage_bearer_is_refused(machine, path):
    resp = await machine.client.post(path, content=b"", headers={"Authorization": "Bearer a.b.c"})
    assert resp.status_code in (401, 403)
    assert resp.status_code != 200
