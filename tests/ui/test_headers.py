"""Security headers on every operator response (spec 5.9.1 step 3; QA ADV-WEB-21)
[REQ-CISO-002].

AT-070 (headers part): the exact CSP, ``nosniff``, ``DENY``, ``no-referrer`` and
``no-store`` on 200, 303, 400, 401, 403, 404, 429, 500 and static responses.
"""

from __future__ import annotations

import pytest

from operator_support import OUTSIDE
from reflex.web import auth

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-070")]

EXPECTED = {
    "content-security-policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self';"
        " connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
}


def assert_headers(response) -> None:
    for name, value in EXPECTED.items():
        assert response.headers.get_list(name) == [value], (response.status_code, name)
    assert len(response.headers["x-request-id"]) == 32


async def test_headers_on_every_status(make_operator):
    clock = [0.0]
    operator = await make_operator(monotonic=lambda: clock[0])
    _uid, password = operator.create_user("alice")
    _nid, norole_pw = operator.create_user("norole", operator=False)

    async def boom():
        raise RuntimeError("forced")

    operator.app.add_api_route("/boom-for-test", boom, methods=["GET"])
    client = await operator.client()
    seen: dict[int, object] = {}
    seen[200] = await client.get("/login")
    seen[303] = await client.get("/pending")
    seen[400] = await client.get("/login", headers={"Host": "evil.example"})
    seen[401] = await operator.submit_login(client, "alice", "wrong-password-value")
    seen[404] = await client.get("/nothing-here")
    seen[500] = await client.get("/boom-for-test")
    norole, _ = await operator.signed_in("norole", norole_pw)
    seen[403] = await norole.get("/ledger")
    outside = await operator.client(OUTSIDE)
    for i in range(auth.SOURCE_FAILURE_LIMIT):
        await operator.submit_login(outside, f"nobody{i}", "x")
    seen[429] = await operator.submit_login(outside, "alice", password)
    for status_code, response in seen.items():
        assert response.status_code == status_code
        assert_headers(response)
    for path in ("/static/reflex.css", "/static/countdown.js", "/static/absent.js"):
        assert_headers(await client.get(path))
    signed, _ = await operator.signed_in("alice", password)
    for path in ("/pending", "/ledger", "/api/v1/status", "/api/v1/ledger/verify", "/livez",
                 "/healthz"):
        assert_headers(await signed.get(path))


async def test_static_assets_are_local_and_typed(operator):
    client = await operator.client()
    css = await client.get("/static/reflex.css")
    js = await client.get("/static/countdown.js")
    assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
    assert js.status_code == 200 and "javascript" in js.headers["content-type"]
    for body in (css.text, js.text):
        assert "http://" not in body and "https://" not in body and "//cdn" not in body
    assert "eval(" not in js.text and "innerHTML" not in js.text
