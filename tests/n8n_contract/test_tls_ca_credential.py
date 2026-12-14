"""P-10 design on n8n 2.20.9: the Wazuh API TLS is verified through the CA credential.

[REQ-N8N-005, P-10; the operator's decision 2026-12-13: renew the manager API certificate
with a name of ``wazuh.manager`` and verify it from n8n through a certificate (CA)
credential, TLS verification on]

A probe workflow (Webhook, then one HTTP Request node shaped like "Wazuh auth" with
the ``httpSslAuth`` credential and "Ignore SSL Issues" off, then Respond) runs in
the local 2.20.9 container against the HTTPS Wazuh mock, whose certificate names
``wazuh.manager``. It must connect with the right CA and the right name, and must
refuse (node error, no request reaching the mock) with another CA or another name.
No container change is needed: the credential is created through the public API.
"""

from __future__ import annotations

import time
import uuid

import n8n_fixtures
import pytest
from n8n_fixtures import N8nServer
from n8n_support import N8nApi

from mocks.wazuh_api import TestCA, WazuhApiMock

# Shared fixtures (n8n_fixtures), bound here so pytest finds them.
n8n = n8n_fixtures.n8n
contract_material = n8n_fixtures.contract_material  # fixture "keys"
wazuh_ca = n8n_fixtures.wazuh_ca
wazuh = n8n_fixtures.wazuh

pytestmark = [pytest.mark.wp18, pytest.mark.at("AT-069")]


def _probe(api: N8nApi, path: str, url: str, basic_id: str, ca_id: str) -> str:
    wf = {
        "name": f"reflex-contract-tls-{path}",
        "nodes": [
            {"id": str(uuid.uuid4()), "name": "Hook", "type": "n8n-nodes-base.webhook",
             "typeVersion": 2.1, "position": [0, 0], "webhookId": str(uuid.uuid4()),
             "parameters": {"httpMethod": "POST", "path": path, "responseMode": "responseNode",
                            "options": {}}},
            {"id": str(uuid.uuid4()), "name": "Wazuh auth", "type": "n8n-nodes-base.httpRequest",
             "typeVersion": 4.4, "position": [200, 0], "onError": "continueErrorOutput",
             "parameters": {
                 "method": "POST", "url": url,
                 "authentication": "genericCredentialType", "genericAuthType": "httpBasicAuth",
                 "provideSslCertificates": True,
                 "options": {"allowUnauthorizedCerts": False, "timeout": 10000,
                             "redirect": {"redirect": {"followRedirects": False}},
                             "response": {"response": {"fullResponse": True, "neverError": True,
                                                       "responseFormat": "text"}}}},
             "credentials": {"httpBasicAuth": {"id": basic_id, "name": "tls basic"},
                             "httpSslAuth": {"id": ca_id, "name": "tls ca"}}},
            {"id": str(uuid.uuid4()), "name": "OK", "type": "n8n-nodes-base.respondToWebhook",
             "typeVersion": 1.5, "position": [400, -100],
             "parameters": {"respondWith": "json",
                            "responseBody": "={{ JSON.stringify({ status: $json.statusCode }) }}",
                            "options": {"responseCode": 200}}},
            {"id": str(uuid.uuid4()), "name": "TLS error",
             "type": "n8n-nodes-base.respondToWebhook", "typeVersion": 1.5, "position": [400, 100],
             "parameters": {"respondWith": "json",
                            "responseBody": "={{ JSON.stringify({ error: String($json.error"
                                            " && $json.error.message || 'error').slice(0, 120) })"
                                            " }}",
                            "options": {"responseCode": 502}}},
        ],
        "connections": {
            "Hook": {"main": [[{"node": "Wazuh auth", "type": "main", "index": 0}]]},
            "Wazuh auth": {"main": [[{"node": "OK", "type": "main", "index": 0}],
                                    [{"node": "TLS error", "type": "main", "index": 0}]]},
        },
        "settings": {"executionOrder": "v1", "saveDataSuccessExecution": "none",
                     "saveDataErrorExecution": "none"},
    }
    st, body, _ = api.call("POST", "/api/v1/workflows", wf, key=True)
    assert st == 200, body
    st, body, _ = api.call("POST", f"/api/v1/workflows/{body['id']}/activate", key=True)
    assert st == 200, body
    return path


def _credential(api: N8nApi, name: str, ctype: str, data: dict) -> str:
    st, body, _ = api.call("POST", "/api/v1/credentials",
                           {"name": name, "type": ctype, "data": data}, key=True)
    assert st == 200, body
    return body["id"]


def test_httpsslauth_schema_offers_a_ca_field(n8n: N8nServer):
    st, body, _ = n8n.api.call("GET", "/api/v1/credentials/schema/httpSslAuth", key=True)
    assert st == 200
    assert "ca" in body["properties"]


def test_ca_credential_verifies_the_manager_certificate(
        n8n: N8nServer, wazuh: WazuhApiMock, wazuh_ca: TestCA, keys, tmp_path):
    api = n8n.api
    wazuh.reset()
    basic = _credential(api, "tls basic", "httpBasicAuth",
                        {"user": "reflex-n8n", "password": keys.wazuh_password})
    good_ca = _credential(api, "tls ca good", "httpSslAuth", {"ca": wazuh_ca.ca_pem})
    other = TestCA(tmp_path / "other")
    bad_ca = _credential(api, "tls ca other", "httpSslAuth", {"ca": other.ca_pem})
    auth = "/security/user/authenticate?raw=true"
    _probe(api, "tls-good", f"https://wazuh.manager:{wazuh.port}{auth}", basic, good_ca)
    _probe(api, "tls-other-ca", f"https://wazuh.manager:{wazuh.port}{auth}", basic, bad_ca)
    # reflex.mock is the same host, but the certificate does not name it.
    _probe(api, "tls-wrong-name", f"https://reflex.mock:{wazuh.port}{auth}", basic, good_ca)
    time.sleep(1)

    st, body, _ = api.webhook("tls-good", None)
    assert (st, body) == (200, {"status": 200})
    assert len(wazuh.calls("POST", "/security/user/authenticate")) == 1
    assert wazuh.calls()[0].basic_ok

    st, body, _ = api.webhook("tls-other-ca", None)
    assert st == 502, body
    st2, body2, _ = api.webhook("tls-wrong-name", None)
    assert st2 == 502, body2
    # Neither refused handshake produced an HTTP request at the mock.
    assert len(wazuh.calls()) == 1
