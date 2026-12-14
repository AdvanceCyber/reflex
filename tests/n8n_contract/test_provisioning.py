"""Provisioning through n8n's public API (spec 7.2, 7.5, 7.6; P-05 path).

[REQ-N8N-008, REQ-CISO-025, REQ-CISO-035, REQ-N8N-010]

Runs the real ``scripts/wazuh-host/provision_n8n_reflex.py`` against the local n8n 2.20.9
container: credentials, rendering, create or update, activation, read-back of the
credential bindings, exports, credential replacement, and the refusals (AT-064
baseline, protected workflow, unpinned or production agent ID, non-https Wazuh URL,
leftover tokens, forbidden strings).
"""

from __future__ import annotations

import importlib.util
import json
import uuid
from pathlib import Path

import n8n_fixtures
import pytest
from n8n_fixtures import contract_config, contract_secrets, n8n_container
from n8n_support import ROOT, run_provision

# Shared fixtures (n8n_fixtures), bound here so pytest finds them.
contract_material = n8n_fixtures.contract_material  # fixture "keys"
wazuh_ca = n8n_fixtures.wazuh_ca
wazuh = n8n_fixtures.wazuh
reflex = n8n_fixtures.reflex

pytestmark = [pytest.mark.wp18, pytest.mark.at("AT-069")]

SPEC = importlib.util.spec_from_file_location("provision_n8n_reflex",
                                              ROOT / "scripts" / "wazuh-host" / "provision_n8n_reflex.py")
prov = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prov)

SETTINGS = {
    "executionOrder": "v1", "saveDataSuccessExecution": "none", "saveDataErrorExecution": "none",
    "saveManualExecutions": False, "saveExecutionProgress": False, "executionTimeout": 120,
    "timezone": "UTC", "callerPolicy": "workflowsFromSameOwner",
}
FORBIDDEN_WORDS = ("$env", "process.env", "crypto")


def _credentials(api) -> dict[str, str]:
    st, body, _ = api.call("GET", "/api/v1/credentials?limit=250", key=True)
    assert st == 200
    return {c["id"]: c["name"] for c in body["data"]}


def _refs(wf: dict) -> dict[str, dict[str, str]]:
    return {n["name"]: {t: r["id"] for t, r in (n.get("credentials") or {}).items()}
            for n in wf["nodes"]}


# ------------------------------------------------------- provisioning fixtures
def _minimal_template(name: str, path: str) -> dict:
    """A Reflex-named workflow holding every credential token and the Config node.

    The provisioning program is tested on this shape in its own n8n, so these tests do
    not depend on the committed templates (the contract cases test those).
    """
    def node(nm, ntype, version, params, creds=None, x=0):
        n = {"id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"reflex-minimal/{name}/{nm}")),
             "name": nm, "type": f"n8n-nodes-base.{ntype}", "typeVersion": version,
             "position": [x, 0], "parameters": params}
        if creds:
            n["credentials"] = creds
        return n

    ca = {"httpSslAuth": {"id": "@@CRED_WAZUH_CA_ID@@", "name": "@@CRED_WAZUH_CA_NAME@@"}}
    engine = {"jwtAuth": {"id": "@@CRED_ENGINE_ID@@", "name": "@@CRED_ENGINE_NAME@@"}}
    http = {"method": "GET", "url": "https://wazuh.manager:1/", "provideSslCertificates": True,
            "options": {"allowUnauthorizedCerts": False,
                        "redirect": {"redirect": {"followRedirects": False}}}}
    nodes = [
        node("Reflex dispatch", "webhook", 2.1,
             {"httpMethod": "POST", "path": path, "authentication": "jwtAuth",
              "responseMode": "responseNode", "options": {}},
             {"jwtAuth": {"id": "@@CRED_DISPATCH_ID@@", "name": "@@CRED_DISPATCH_NAME@@"}}),
        node("Config", "set", 3.4,
             {"mode": "manual", "includeOtherFields": True, "include": "all",
              "assignments": {"assignments": [{"id": "c", "name": "Config", "type": "object",
                                               "value": "@@CONFIG_JSON@@"}]}, "options": {}},
             x=200),
        node("Sign claim", "jwt", 1, {"operation": "sign", "useJson": True,
                                      "claimsJson": "{}", "options": {}}, engine, 400),
        node("Wazuh auth", "httpRequest", 4.4,
             dict(http, authentication="genericCredentialType", genericAuthType="httpBasicAuth"),
             {"httpBasicAuth": {"id": "@@CRED_WAZUH_ID@@", "name": "@@CRED_WAZUH_NAME@@"}, **ca},
             600),
        node("Wazuh AR", "httpRequest", 4.4, dict(http), ca, 800),
        node("Result", "set", 3.4, {"mode": "manual", "assignments": {"assignments": []},
                                    "options": {}}, x=1000),
        node("Wazuh logout", "httpRequest", 4.4, dict(http), ca, 1200),
        node("Sign callback", "jwt", 1, {"operation": "sign", "useJson": True,
                                         "claimsJson": "{}", "options": {}}, engine, 1400),
        node("Done", "respondToWebhook", 1.5, {"respondWith": "noData",
                                               "options": {"responseCode": 202}}, x=1600),
    ]
    order = [n["name"] for n in nodes]
    conns = {a: {"main": [[{"node": b, "type": "main", "index": 0}]]}
             for a, b in zip(order, order[1:], strict=False)}
    return {"name": name, "nodes": nodes, "connections": conns, "settings": dict(SETTINGS)}


@pytest.fixture(scope="module")
def pn8n():
    with n8n_container() as server:
        yield server


@pytest.fixture(scope="module")
def ptemplates(tmp_path_factory):
    d = tmp_path_factory.mktemp("ptemplates")
    for name, path, fname in (("Reflex P1 Act", "reflex-p1-act", "reflex-p1-act.template.json"),
                              ("Reflex P1 Rollback", "reflex-p1-rollback",
                               "reflex-p1-rollback.template.json")):
        (d / fname).write_text(json.dumps(_minimal_template(name, path)), encoding="utf-8")
    return d


def _run(pn8n, keys, wazuh_ca, reflex, wazuh, workdir, ptemplates, **kw):
    cfg = contract_config(reflex, wazuh, **kw.pop("config", {}))
    return run_provision(n8n_url=pn8n.url, container=pn8n.container, api_key=pn8n.api.api_key,
                         secrets_=contract_secrets(keys, wazuh_ca), config=cfg, workdir=workdir,
                         templates=ptemplates, **kw)


@pytest.fixture(scope="module")
def pprov(pn8n, keys, wazuh_ca, reflex, wazuh, ptemplates, tmp_path_factory):
    workdir = tmp_path_factory.mktemp("pprov")
    proc = _run(pn8n, keys, wazuh_ca, reflex, wazuh, workdir, ptemplates)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    act = pn8n.api.workflow_by_name("Reflex P1 Act")
    rollback = pn8n.api.workflow_by_name("Reflex P1 Rollback")
    return {"act": act["id"], "rollback": rollback["id"], "exports": workdir / "exports",
            "output": proc.stdout}


# ------------------------------------------------------------------ live runs
def test_provisioning_creates_active_workflows_with_bound_credentials(pn8n, pprov):
    api = pn8n.api
    creds = _credentials(api)
    assert {"Reflex dispatch JWT (HS256)", "Reflex engine JWT (HS256)",
            "Reflex Wazuh API (reflex-n8n)", "Reflex Wazuh API CA"} <= set(creds.values())
    by_name = {v: k for k, v in creds.items()}
    for wid, path in ((pprov["act"], "reflex-p1-act"), (pprov["rollback"], "reflex-p1-rollback")):
        st, wf, _ = api.call("GET", f"/api/v1/workflows/{wid}", key=True)
        assert st == 200 and wf["active"] is True
        for k, v in SETTINGS.items():
            assert wf["settings"][k] == v
        assert "errorWorkflow" not in wf["settings"]
        refs = _refs(wf)
        assert refs["Reflex dispatch"] == {"jwtAuth": by_name["Reflex dispatch JWT (HS256)"]}
        assert refs["Sign claim"] == {"jwtAuth": by_name["Reflex engine JWT (HS256)"]}
        assert refs["Sign callback"] == {"jwtAuth": by_name["Reflex engine JWT (HS256)"]}
        assert refs["Wazuh auth"] == {"httpBasicAuth": by_name["Reflex Wazuh API (reflex-n8n)"],
                                      "httpSslAuth": by_name["Reflex Wazuh API CA"]}
        for node in ("Wazuh AR", "Wazuh logout"):
            assert refs[node] == {"httpSslAuth": by_name["Reflex Wazuh API CA"]}
        hook = next(n for n in wf["nodes"] if n["name"] == "Reflex dispatch")
        assert hook["parameters"]["path"] == path
        config = next(n for n in wf["nodes"] if n["name"] == "Config")
        value = json.loads(config["parameters"]["assignments"]["assignments"][0]["value"])
        assert value["test_agent_id"] == "001"
        assert value["wazuh_base_url"].startswith("https://wazuh.manager:")
        assert set(value) == {"test_agent_id", "reflex_base_url", "wazuh_base_url", "estate_ips"}


def test_exports_hold_ids_and_names_only(pprov, keys):
    for fname in ("reflex-p1-act.json", "reflex-p1-rollback.json"):
        text = (pprov["exports"] / fname).read_text(encoding="utf-8")
        for secret in (keys.dispatch, keys.engine, keys.wazuh_password):
            assert secret not in text
        for word in FORBIDDEN_WORDS:
            assert word not in text
        wf = json.loads(text)
        for node in wf["nodes"]:
            for ref in (node.get("credentials") or {}).values():
                assert set(ref) == {"id", "name"}
    assert "Delete the API key reflex-provision-20261213 in n8n Settings now" in pprov["output"]
    assert "container unchanged" in pprov["output"]


def test_reprovisioning_replaces_credentials_and_keeps_workflow_ids(
        pn8n, pprov, keys, wazuh_ca, reflex, wazuh, ptemplates, tmp_path):
    api = pn8n.api
    before = _credentials(api)
    proc = _run(pn8n, keys, wazuh_ca, reflex, wazuh, tmp_path, ptemplates)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    after = _credentials(api)
    reflex_before = {k for k, v in before.items() if v.startswith("Reflex ")}
    assert not (reflex_before & set(after)), "old Reflex credentials must be deleted"
    assert "Reflex dispatch JWT (HS256) 20261213" in after.values()
    st, wf, _ = api.call("GET", f"/api/v1/workflows/{pprov['act']}", key=True)
    assert st == 200 and wf["active"]
    new_dispatch = next(k for k, v in after.items() if v == "Reflex dispatch JWT (HS256) 20261213")
    assert _refs(wf)["Reflex dispatch"] == {"jwtAuth": new_dispatch}
    assert api.workflow_by_name("Reflex P1 Act")["id"] == pprov["act"]


def test_a_foreign_workflow_and_its_credential_are_never_touched(
        pn8n, pprov, keys, wazuh_ca, reflex, wazuh, ptemplates, tmp_path):
    api = pn8n.api
    st, cred, _ = api.call("POST", "/api/v1/credentials", {
        "name": "Reflex lookalike used by someone else", "type": "httpBasicAuth",
        "data": {"user": "x", "password": "y"}}, key=True)
    assert st == 200
    foreign = {
        "name": "Wazuh SOAR (foreign)",
        "nodes": [{"id": "0b8f5f0e-3c3a-4c5e-9d55-6a1f4b7c9a01", "name": "Hook",
                   "type": "n8n-nodes-base.webhook", "typeVersion": 2.1, "position": [0, 0],
                   "webhookId": "5a2f1c0e-7b1d-4c39-8f8e-0e9c3c2b1a77",
                   "parameters": {"httpMethod": "POST", "path": "wazuh-soar-foreign",
                                  "options": {}}},
                  {"id": "0b8f5f0e-3c3a-4c5e-9d55-6a1f4b7c9a02", "name": "Call",
                   "type": "n8n-nodes-base.httpRequest", "typeVersion": 4.4, "position": [200, 0],
                   "parameters": {"url": "https://example.invalid/",
                                  "authentication": "genericCredentialType",
                                  "genericAuthType": "httpBasicAuth", "options": {}},
                   "credentials": {"httpBasicAuth": {"id": cred["id"],
                                                     "name": cred["name"]}}}],
        "connections": {"Hook": {"main": [[{"node": "Call", "type": "main", "index": 0}]]}},
        "settings": {"executionOrder": "v1"},
    }
    st, wf, _ = api.call("POST", "/api/v1/workflows", foreign, key=True)
    assert st == 200
    _, before, _ = api.call("GET", f"/api/v1/workflows/{wf['id']}", key=True)
    proc = _run(pn8n, keys, wazuh_ca, reflex, wazuh, tmp_path, ptemplates)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    _, after, _ = api.call("GET", f"/api/v1/workflows/{wf['id']}", key=True)
    assert (after["versionId"], after["updatedAt"], after["active"]) == \
        (before["versionId"], before["updatedAt"], before["active"])
    assert cred["id"] in _credentials(api)


def test_baseline_mismatch_stops_before_any_api_call(
        pn8n, pprov, keys, wazuh_ca, reflex, wazuh, ptemplates, tmp_path):
    api = pn8n.api
    before = _credentials(api)

    def corrupt(workdir: Path) -> None:
        (workdir / "AT-064-baseline.txt").write_text(
            "env_sha256: " + "0" * 64 + "\nstarted_at: 2020-01-01T00:00:00Z\n")

    proc = _run(pn8n, keys, wazuh_ca, reflex, wazuh, tmp_path, ptemplates, extra=corrupt)
    assert proc.returncode == 1
    assert "n8n container differs from the AT-064 baseline" in proc.stderr
    assert _credentials(api) == before


@pytest.mark.parametrize("agent", ["UNPINNED", "000", "005", "008", "010", "011", "012", "12",
                                   "123456", "001 "])
def test_unpinned_or_production_agent_is_refused_before_any_write(
        pn8n, pprov, keys, wazuh_ca, reflex, wazuh, ptemplates, tmp_path, agent):
    api = pn8n.api
    before = _credentials(api)
    proc = _run(pn8n, keys, wazuh_ca, reflex, wazuh, tmp_path, ptemplates,
                config={"test_agent_id": agent})
    assert proc.returncode == 1
    assert "test_agent_id" in proc.stderr
    assert _credentials(api) == before


# -------------------------------------------------------------------- unit level
def test_committed_config_is_refused_until_the_test_agent_is_pinned(tmp_path):
    cfg = json.loads((ROOT / "n8n" / "workflows" / "config.json").read_text())
    unpinned = tmp_path / "config.json"
    unpinned.write_text(json.dumps({**cfg, "test_agent_id": "UNPINNED"}))
    with pytest.raises(prov.ProvisionError, match="test_agent_id"):
        prov.load_config(unpinned)
    if cfg["test_agent_id"] != "UNPINNED":  # pinned at WP-24 (CH-04): the committed file loads
        assert prov.load_config(ROOT / "n8n" / "workflows" / "config.json")


def test_committed_config_matches_the_rbac_policy_resource():
    cfg = json.loads((ROOT / "n8n" / "workflows" / "config.json").read_text())
    policy = json.loads((ROOT / "wazuh" / "rbac" / "policy.json").read_text())
    assert policy["policy"]["resources"] == [f"agent:id:{cfg['test_agent_id']}"]
    assert cfg["wazuh_base_url"] == "https://wazuh.manager:55000"
    assert cfg["reflex_base_url"] == "http://100.64.0.10:8470"
    assert cfg["estate_ips"] == ["203.0.113.40", "203.0.113.20", "203.0.113.10",
                                 "203.0.113.30"]


@pytest.mark.parametrize("override, match", [
    ({"wazuh_base_url": "http://wazuh.manager:55000"}, "https"),
    ({"wazuh_base_url": "https://wazuh.manager:55000/x"}, "https"),
    ({"reflex_base_url": "ftp://100.64.0.10:8470"}, "reflex_base_url"),
    ({"estate_ips": ["not-an-ip"]}, "estate_ips"),
    ({"wazuh_logout": "yes"}, "wazuh_logout"),
    ({"extra": 1}, "exactly"),
])
def test_config_refusals(tmp_path, override, match):
    cfg = {"test_agent_id": "001", "reflex_base_url": "http://100.64.0.10:8470",
           "wazuh_base_url": "https://wazuh.manager:55000", "estate_ips": ["203.0.113.10"]}
    cfg.update(override)
    p = tmp_path / "c.json"
    p.write_text(json.dumps(cfg))
    with pytest.raises(prov.ProvisionError, match=match):
        prov.load_config(p)


def test_engine_ring_parsing_matches_reflex():
    from reflex.crypto.keyring import parse

    k1, k2 = "A" * 43, "b" * 64
    ring = f"v1;active=k2;k1={k1};k2={k2}"
    assert prov.active_engine_entry(ring) == ("k2", k2)
    assert parse(ring).active == "k2" and parse(ring).active_key == k2.encode()
    for bad in ("v1;active=k3;k1=" + k1, "v2;active=k1;k1=" + k1, "v1;active=k1;k1=short",
                f"v1;active=k1;k1={k1};k1={k2}"):
        with pytest.raises(prov.ProvisionError):
            prov.active_engine_entry(bad)


@pytest.mark.parametrize("pw, ok", [
    ("Abcdef1!", True), ("abcdef1!", False), ("ABCDEF1!", False), ("Abcdefg!", False),
    ("Abcdefg1", False), ("Ab1!", False), ("A" * 30 + "b" * 30 + "1!!!!", False),
    ("Abc def1!", False),
])
def test_wazuh_password_policy(pw, ok):
    if ok:
        prov.check_password(pw)
    else:
        with pytest.raises(prov.ProvisionError):
            prov.check_password(pw)


def test_ca_pem_accepts_certificates_only(wazuh_ca):
    assert prov.normalise_pem(wazuh_ca.ca_pem) == wazuh_ca.ca_pem.strip() + "\n"
    with pytest.raises(prov.ProvisionError):
        # a private key generated at test time (the mock server's), never a fixed vector
        prov.normalise_pem(wazuh_ca.ca_pem + wazuh_ca.key_path.read_text(encoding="ascii"))
    with pytest.raises(prov.ProvisionError):
        prov.normalise_pem("not a certificate")


def _template(name: str) -> dict:
    return _minimal_template("Reflex P1 Act", "reflex-p1-act")


CREDS = {"dispatch": ("1", "D"), "engine": ("2", "E"), "wazuh": ("3", "W"), "wazuh_ca": ("4", "C")}
CFG = {"test_agent_id": "001", "reflex_base_url": "http://r:1", "wazuh_base_url": "https://w:2",
       "estate_ips": ["203.0.113.10"], "wazuh_logout": True}


def test_render_fills_every_token_and_drops_logout_when_p06_finds_none():
    tpl = _template("reflex-p1-act.template.json")
    wf = prov.render(tpl, CREDS, CFG)
    text = json.dumps(wf)
    assert "@@" not in text
    assert any(n["name"] == "Wazuh logout" for n in wf["nodes"])
    no_logout = prov.render(tpl, CREDS, CFG | {"wazuh_logout": False})
    assert not any(n["name"] == "Wazuh logout" for n in no_logout["nodes"])
    assert "Wazuh logout" not in no_logout["connections"]
    assert no_logout["connections"]["Result"]["main"] == [
        [{"node": "Sign callback", "type": "main", "index": 0}]]


@pytest.mark.parametrize("poison", ["@@CRED_UNKNOWN_ID@@", "process.env.X", "$env.X",
                                    "require('crypto')"])
def test_render_refuses_leftovers_and_forbidden_strings(poison):
    tpl = _template("reflex-p1-act.template.json")
    tpl["nodes"][0]["notes"] = poison
    with pytest.raises(prov.ProvisionError):
        prov.render(tpl, CREDS, CFG)


def test_render_refuses_a_code_node():
    tpl = _template("reflex-p1-act.template.json")
    tpl["nodes"].append({"name": "X", "type": "n8n-nodes-base.code", "parameters": {}})
    with pytest.raises(prov.ProvisionError, match="Code node"):
        prov.render(tpl, CREDS, CFG)


def test_writes_to_protected_or_foreign_workflows_are_refused():
    api = prov.N8n("http://127.0.0.1:9", "k", [])
    api.reflex_ids = {"abc": "Reflex P1 Act"}
    for method, path, body in (
            ("PUT", "/api/v1/workflows/ExampleWorkflow1", {}),
            ("POST", "/api/v1/workflows/ExampleWorkflow1/activate", None),
            ("POST", "/api/v1/workflows/ExampleWorkflow1/deactivate", None),
            ("DELETE", "/api/v1/workflows/ExampleWorkflow1", None),
            ("PUT", "/api/v1/workflows/other", {}),
            ("POST", "/api/v1/workflows", {"name": "Something else"}),
            ("POST", "/rest/workflows", {}),
    ):
        with pytest.raises(prov.ProvisionError, match="refusing"):
            api.write(method, path, body)


def test_only_loopback_n8n_is_accepted():
    for url in ("http://10.0.0.1:5678", "https://127.0.0.1:5678", "http://127.0.0.1",
                "http://localhost:5678"):
        with pytest.raises(prov.ProvisionError):
            prov.N8n(url, "k", [])


def test_wrapper_follows_the_7_6_rules():
    text = (ROOT / "scripts" / "wazuh-host" / "provision-n8n-reflex.sh").read_text()
    assert "set -euo pipefail" in text and "umask 077" in text
    assert "mktemp -d /dev/shm/reflex-n8n.XXXXXX" in text
    assert "shred -u" in text and "trap cleanup EXIT" in text
    assert ". /opt/reflex-ops/infisical-access.sh" in text
    assert 'IDENTITY=$(site REFLEX_VAULT_N8N_IDENTITY)' in text
    assert 'infisical_login "/etc/reflex/infisical/$IDENTITY.env"' in text
    for pair in ("REFLEX_DISPATCH_JWT_KEY:$ENGINE_PATH", "REFLEX_ENGINE_JWT_KEY:$ENGINE_PATH",
                 "WAZUH_API_REFLEX_USER:$N8N_PATH", "WAZUH_API_REFLEX_PASSWORD:$N8N_PATH",
                 "WAZUH_API_CA_PEM:$N8N_PATH"):
        assert pair in text
    assert "unset INFISICAL_TOKEN" in text
    assert 'mv /dev/shm/reflex-n8n-api-key "$WORK/api_key"' in text
    assert "python3 -I /opt/reflex-ops/provision_n8n_reflex.py" in text
    assert "ExampleWorkflow1" not in text.replace("Never touches workflow ExampleWorkflow1", "")
    helper = (ROOT / "scripts" / "wazuh-host" / "provision_n8n_reflex.py").read_text()
    assert "ossec.conf" not in helper and "custom-n8n" in helper  # named only to say: untouched
