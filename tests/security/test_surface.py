"""FastAPI surface of both API services (spec 5.1, 5.2, 5.9.1; QA ADV-INT-23, ADV-INT-24,
ADV-WEB-22) [REQ-CISO-018, REQ-CISO-019].

AT-079: ``/docs``, ``/redoc`` and ``/openapi.json`` are 404 on the machine and
the operator app; no response echoes request input; an unhandled error is a
generic 500 carrying the request ID and no traceback; the logged peer is the
socket peer whatever ``X-Forwarded-For`` says; 1,000 unauthenticated requests
give at most 10 log lines per peer and a counter of 1,000, and change nothing
in the database.
"""

from __future__ import annotations

import logging

import httpx
import pytest

from conftest import ALERTS_DIR, alert_body, load_alert
from operator_support import OUTSIDE, csrf_from

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-079")]

DOC_PATHS = ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect")
MARKER = "<script>alert('reflex-probe')</script>"


def _first_fixture() -> str:
    return sorted(p.name for p in ALERTS_DIR.glob("*.json"))[0]


def _auth_lines(caplog, event: str = "auth_failure") -> list[logging.LogRecord]:
    return [r for r in caplog.records if getattr(r, "event", "") == event]


# --------------------------------------------------------------------------
# No API docs (5.2)
# --------------------------------------------------------------------------
async def test_no_docs_on_the_machine_app(machine):
    for path in DOC_PATHS:
        assert (await machine.client.get(path)).status_code == 404, path


async def test_no_docs_on_the_operator_app(operator):
    client = await operator.client()
    for path in DOC_PATHS:
        response = await client.get(path)
        assert response.status_code == 404, path
        assert "swagger" not in response.text.lower() and "redoc" not in response.text.lower()
    assert operator.app.openapi_url is None and operator.app.docs_url is None
    assert operator.app.redoc_url is None and operator.app.debug is False


async def test_machine_routes_are_not_on_the_operator_port(operator):
    client = await operator.client()
    for path in ("/api/v1/intake/wazuh", "/api/engine/claim", "/api/engine/callback"):
        assert (await client.post(path, content=b"{}")).status_code == 404


# --------------------------------------------------------------------------
# No echoed input (REQ-CISO-019, ADV-WEB-22)
# --------------------------------------------------------------------------
async def test_operator_never_echoes_input(operator):
    operator.create_user("alice")
    client = await operator.client()
    probes = [
        await client.get(f"/incidents/{MARKER}"),
        await client.get(f"/no-such-page/{MARKER}"),
        await client.get("/login", params={"next": MARKER}),
        await operator.submit_login(client, MARKER[:60], "wrong-password-value"),
        await operator.submit_login(client, "alice", MARKER),
        await client.post("/login", content=MARKER.encode(),
                          headers={"Content-Type": "application/x-www-form-urlencoded"}),
    ]
    for response in probes:
        assert "reflex-probe" not in response.text, response.status_code
        assert MARKER not in response.text


async def test_overlong_password_and_oversized_form(operator):
    operator.create_user("alice")
    client = await operator.client()
    _page, token = await operator.login_page(client)
    long_password = "Q7" * 5000  # 10,000 characters
    response = await client.post("/login", data={"username": "alice", "password": long_password,
                                                 "login_csrf": token})
    assert response.status_code in (400, 413) and "Q7Q7" not in response.text
    big = {"username": "alice", "password": "x", "login_csrf": token, "pad": "y" * 9000}
    response = await client.post("/login", data=big)
    assert response.status_code in (400, 413) and "yyyy" not in response.text


async def test_machine_validation_error_does_not_echo(machine):
    alert = load_alert(_first_fixture())
    alert["rule"]["level"] = MARKER
    response = await machine.post(alert_body(alert))
    assert response.status_code in (202, 200, 422)
    assert "reflex-probe" not in response.text


# --------------------------------------------------------------------------
# Generic 500 with the request ID (5.1, 5.10.3)
# --------------------------------------------------------------------------
async def test_operator_500_is_generic_with_request_id(operator, caplog):
    async def boom():
        raise RuntimeError("secret-internal-detail")

    operator.app.add_api_route("/boom-for-test", boom, methods=["GET"])
    client = await operator.client()
    response = await client.get("/boom-for-test")
    assert response.status_code == 500
    request_id = response.headers["x-request-id"]
    assert f"Internal error. Request ID {request_id}." in response.text
    assert "secret-internal-detail" not in response.text and "Traceback" not in response.text
    assert response.headers["content-security-policy"].startswith("default-src 'none'")


async def test_machine_500_is_generic_with_request_id(machine):
    async def boom():
        raise RuntimeError("secret-internal-detail")

    machine.app.add_api_route("/boom-for-test", boom, methods=["GET"])
    # Starlette's ServerErrorMiddleware re-raises after sending the 500 (for the
    # server's own log); the client still receives the generic body.
    transport = httpx.ASGITransport(app=machine.app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8470",
                                 follow_redirects=False) as client:
        response = await client.get("/boom-for-test")
    assert response.status_code == 500
    body = response.json()
    assert set(body) == {"error", "request_id"} and body["error"] == "internal"
    assert len(body["request_id"]) == 32
    assert "secret-internal-detail" not in response.text


# --------------------------------------------------------------------------
# Socket peer only (ADV-INT-24)
# --------------------------------------------------------------------------
async def test_machine_logs_the_socket_peer_despite_forwarded_headers(machine, caplog):
    caplog.set_level(logging.INFO)
    response = await machine.client.post(
        "/api/v1/intake/wazuh", content=b"{}",
        headers={"X-Forwarded-For": "100.64.0.20", "X-Real-IP": "100.64.0.20",
                 "Forwarded": "for=100.64.0.20", "Content-Type": "application/json"})
    assert response.status_code == 401
    lines = _auth_lines(caplog)
    assert lines and all(r.peer == "127.0.0.1" for r in lines)


async def test_operator_logs_the_socket_peer_despite_forwarded_headers(operator, caplog):
    caplog.set_level(logging.INFO)
    client = await operator.client(OUTSIDE)
    response = await client.get("/api/v1/status",
                                headers={"X-Forwarded-For": "127.0.0.1",
                                         "X-Real-IP": "127.0.0.1"})
    assert response.status_code == 401
    lines = _auth_lines(caplog)
    assert lines and all(r.peer == OUTSIDE for r in lines)


# --------------------------------------------------------------------------
# Sampled auth-failure logging (ADV-INT-23)
# --------------------------------------------------------------------------
async def test_machine_1000_unsigned_requests(machine, caplog):
    caplog.set_level(logging.INFO)
    before = machine.counts()
    body = alert_body(load_alert(_first_fixture()))
    for _ in range(1000):
        response = await machine.client.post("/api/v1/intake/wazuh", content=body,
                                             headers={"Content-Type": "application/json"})
        assert response.status_code == 401
    assert len(_auth_lines(caplog)) <= 10
    assert sum(machine.ctx.sampler.failures().values()) == 1000
    assert machine.counts() == before


async def test_operator_1000_unauthenticated_api_requests(operator, caplog):
    caplog.set_level(logging.INFO)
    head = operator.query("SELECT seq FROM reflex.ledger_head")[0][0]
    client = await operator.client()
    for _ in range(1000):
        response = await client.post("/api/v1/ledger/verify")
        assert response.status_code == 401 and response.json() == {"error": "unauthorized"}
    assert len(_auth_lines(caplog)) <= 10
    assert sum(operator.ctx.sampler.failures().values()) == 1000
    assert operator.setting("verify_requested_at") is None
    assert operator.query("SELECT seq FROM reflex.ledger_head")[0][0] == head


async def test_operator_csrf_failures_are_counted(operator):
    _uid, password = operator.create_user("alice")
    client, token = await operator.signed_in("alice", password)
    assert csrf_from((await client.get("/pending")).text) == token
    for _ in range(3):
        assert (await client.post("/api/v1/ledger/verify")).status_code == 403
    assert operator.ctx.sampler.failures()[("/api/v1/ledger/verify", "csrf")] == 3
