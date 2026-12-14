"""AT-065: outbound requests never follow redirects; only configured bases and validated
values reach a URL or a signed token (spec 4.4, 5.5.1, 6.1, 6.9; QA ADV-MISC-04)
[REQ-SEC-016, REQ-PB-001].

No real host is contacted: the enrichment and Telegram clients run over mock
transports and the dispatch client over respx.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import secrets
import uuid

import httpx
import pytest
import respx

from conftest import ROOT
from mocks.telegram_api import BASE_URL, TelegramMock
from reflex.domain import manifest as manifest_mod
from reflex.services import dispatch, enrichment
from reflex.services.enrichment import ABUSEIPDB, GREYNOISE, Provider
from reflex.telegram.client import BotClient, TelegramApiError
from telegram_support import fake_token

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-065")]

EVIL = "http://evil.example/steal"


class Redirector:
    """A transport that answers every request with a 302 to ``EVIL`` and records requests."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []

    async def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(302, headers={"location": EVIL})


# --------------------------------------------------------------------------
# Redirects (REQ-SEC-016)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("name", [ABUSEIPDB, GREYNOISE])
async def test_enrichment_does_not_follow_a_302(name, caplog):
    redirector = Redirector()

    def factory() -> httpx.AsyncClient:
        client = enrichment.default_client()
        client._transport = httpx.MockTransport(redirector.handler)  # same client settings
        return client

    assert enrichment.default_client().follow_redirects is False
    result = await enrichment.lookup(Provider(name, "test-key-not-real"), "45.77.10.99",
                                     client_factory=factory)
    assert result is None
    assert len(redirector.requests) == 1 and redirector.requests[0].url.host != "evil.example"
    assert f"enrichment_error provider={name} class=redirect" in caplog.text


async def test_dispatch_does_not_follow_a_302():
    client = dispatch.new_client()
    assert client.follow_redirects is False
    prepared = dispatch.Prepared(
        run_id=str(uuid.uuid4()), tenant_id=str(uuid.uuid4()), nonce_id=str(uuid.uuid4()),
        url="http://100.64.0.20:8471/webhook/reflex-p1-act",
        bearer="test.bearer.value", remaining_s=60.0, srcip="45.77.10.99", agent_id="013")
    with respx.mock(assert_all_called=False) as router:
        act = router.post(prepared.url).mock(
            return_value=httpx.Response(302, headers={"location": EVIL}))
        evil = router.route(host="evil.example").mock(return_value=httpx.Response(200))
        result = await dispatch._attempt(client, prepared, 1)
    await client.aclose()
    assert (result.http_status, result.outcome) == (302, "refused")
    assert act.call_count == 1 and evil.call_count == 0


async def test_telegram_client_does_not_follow_a_302(caplog):
    redirector = Redirector()
    client = BotClient(fake_token(), BASE_URL, transport=httpx.MockTransport(redirector.handler))
    with pytest.raises(TelegramApiError) as info:
        await client.get_me()
    await client.aclose()
    assert info.value.status == 302 and info.value.description == "redirect not followed"
    assert len(redirector.requests) == 1
    assert "telegram_error method=getMe status=302 description=redirect not followed" \
        in caplog.text


async def test_telegram_client_settings():
    mock = TelegramMock(token=fake_token())
    client = BotClient(mock.token, BASE_URL, transport=mock.transport())
    assert client._http.follow_redirects is False
    assert client._http.timeout == httpx.Timeout(10.0, read=10.0)
    await client.get_updates(0, timeout=0)
    assert mock.methods() == ["getUpdates"]
    await client.aclose()


# --------------------------------------------------------------------------
# Manifest paths (REQ-PB-001)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("path", ["//evil.example/x", "https://x", "http://evil.example/webhook",
                                  "/webhook/reflex-p1-act/../../x", "/webhook/REFLEX"])
def test_manifest_webhook_paths_outside_the_pattern_are_rejected(path):
    doc = _seed_doc()
    _set_webhook(doc, path)
    with pytest.raises(manifest_mod.ManifestError):
        manifest_mod.load(doc)
    with pytest.raises(dispatch.DispatchError):
        dispatch.engine_url("http://100.64.0.20:8471", doc, "act")


def test_the_seed_manifest_builds_a_url_on_the_configured_base():
    url = dispatch.engine_url("http://100.64.0.20:8471", _seed_doc(), "act")
    assert url == "http://100.64.0.20:8471/webhook/reflex-p1-act"


def _seed_doc() -> dict:
    return json.loads((ROOT / "seeds" / "playbook-p1-v1.json").read_text(encoding="utf-8"))


def _set_webhook(doc: dict, path: str) -> None:
    assert doc["act_webhook"] == "/webhook/reflex-p1-act"
    doc["act_webhook"] = path


# --------------------------------------------------------------------------
# Agent IDs are validated before any token is signed (REQ-SEC-016)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("agent", ["008&x=1", "8", "000", "0081234", "01a", " 013"])
def test_bad_agent_id_is_rejected_before_signing(agent, monkeypatch):
    signed = []
    monkeypatch.setattr(dispatch, "encode_token", lambda *a, **k: signed.append(a))
    with pytest.raises(dispatch.DispatchError):
        dispatch.validate_agent_id(agent)
    with pytest.raises(dispatch.DispatchError):
        dispatch.build_claims(
            purpose="act", jti=secrets.token_urlsafe(24), iat=1_765_000_000,
            run_id=uuid.uuid4(), incident_id=uuid.uuid4(), tenant_id=uuid.uuid4(),
            tenant_slug="tenant0", agent_id=agent, srcip="45.77.10.99",
            block_until=1_765_003_600,
            approver={"id": str(uuid.uuid4()), "telegram_user_id": 1000000002,
                      "channel": "telegram", "decided_at": dt.datetime.now(dt.UTC).isoformat()},
            rb_token="0" * 64)
    assert signed == []


async def test_bad_agent_id_never_enters_reflex_through_intake(make_machine, caplog):
    from p1_support import MACHINE_ENV, alert

    caplog.set_level(logging.INFO)
    machine = await make_machine(env=MACHINE_ENV)
    body = alert("45.77.10.98")
    body["agent"]["id"] = "008&x=1"
    response = await machine.post(body)
    assert response.status_code == 422
    assert machine.counts()["runs"] == 0
