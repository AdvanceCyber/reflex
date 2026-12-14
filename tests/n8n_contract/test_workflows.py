"""AT-069 contract: the provisioned "Reflex P1 Act" and "Reflex P1 Rollback" workflows.

[REQ-DSP-002, REQ-N8N-001..007, REQ-CISO-004; spec 7.3, 7.3.1, 7.4; QA plan 3.3
ADV-N8N-01..10, -18, -19, -20, W-A17-01/02, W-A28-05 (503 case)]

The committed templates are provisioned once per session into a local
``n8nio/n8n:2.20.9`` (by digest) through ``provision_n8n_reflex.py`` (n8n_fixtures
``provisioned``), against the mock Reflex machine API (every engine token verified
with Reflex's own profile and parsers) and the HTTPS Wazuh API mock (TLS verified
through the CA credential, name ``wazuh.manager``). Dispatch tokens are real
Reflex dispatch tokens (``reflex.services.dispatch``), tampered where a case says so.

Each case appends one observation line (status, body, responding node where the
response identifies it) to ``$REFLEX_AT069_RECORD`` (default
``build/n8n_contract/AT-069-observations.jsonl``) for the AT-069 evidence file.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path
from typing import Any

import n8n_fixtures
import pytest
from n8n_fixtures import TEST_AGENT_ID, N8nServer, Provisioned
from n8n_support import ROOT, alg_none_token, new_key

# Shared fixtures (n8n_fixtures), bound here so pytest finds them.
n8n = n8n_fixtures.n8n
contract_material = n8n_fixtures.contract_material  # fixture "keys"
wazuh_ca = n8n_fixtures.wazuh_ca
wazuh = n8n_fixtures.wazuh
reflex = n8n_fixtures.reflex
provisioned = n8n_fixtures.provisioned
mocks = n8n_fixtures.mocks
dispatch = n8n_fixtures.dispatch

pytestmark = [pytest.mark.wp18, pytest.mark.at("AT-069")]

ACT, ROLLBACK = "reflex-p1-act", "reflex-p1-rollback"
SRCIP = "203.0.113.77"
RECORD = Path(os.environ.get("REFLEX_AT069_RECORD",
                             ROOT / "build" / "n8n_contract" / "AT-069-observations.jsonl"))
ESTATE = ["203.0.113.40", "203.0.113.20", "203.0.113.10", "203.0.113.30"]


def _observe(case: str, status: int, body: Any, headers: dict[str, str], **extra: Any) -> None:
    node = {(401, '{"error": "unauthorized"}'): "401 scheme",
            (403, '{"error": "invalid_token"}'): "403 token",
            (422, '{"error": "invalid_claims"}'): "422 claims",
            (422, '{"error": "rejected"}'): "422 checks",
            (409, '{"error": "claim_refused"}'): "409 claim",
            (503, '{"error": "claim_unreachable"}'): "503 claim",
            (202, '{"status": "accepted"}'): "202 accepted"}.get(
        (status, json.dumps(body, sort_keys=True) if isinstance(body, dict) else ""),
        "n8n webhook layer (before any workflow node)")
    RECORD.parent.mkdir(parents=True, exist_ok=True)
    line = {"case": case, "status": status, "body": body, "responding_node": node,
            "www_authenticate": {k.lower(): v for k, v in headers.items()}
            .get("www-authenticate"), **extra}
    with RECORD.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(line, sort_keys=True) + "\n")


def _fire(n8n: N8nServer, path: str, authorization: str | None, case: str,
          body: Any = None, **extra: Any) -> tuple[int, Any, dict[str, str]]:
    status, resp, headers = n8n.api.webhook(path, authorization, body)
    _observe(case, status, resp, headers, **extra)
    return status, resp, headers


def _no_side_effects(reflex, wazuh, settle: float = 1.0) -> None:
    time.sleep(settle)
    assert reflex.of("claim") == [], "a claim request reached Reflex"
    assert reflex.of("callback") == []
    assert wazuh.calls() == [], "a Wazuh API call was made"


def _callback(reflex, count: int = 1, timeout: float = 45) -> list:
    got = reflex.wait_for("callback", count, timeout)
    assert len(got) >= count, f"expected {count} callback(s), got {len(got)}"
    return got


# --------------------------------------------------------------- happy paths
def test_act_happy_path_exact_wazuh_calls_and_engine_tokens(n8n, provisioned, mocks, dispatch):
    reflex, wazuh = mocks
    claims = dispatch.claims("act")
    status, body, _ = _fire(n8n, ACT, "Bearer " + dispatch.token(claims), "act happy path")
    assert (status, body) == (202, {"status": "accepted"})

    cb = _callback(reflex)[0]
    assert cb.error is None, cb.error
    claim = reflex.of("claim")
    assert len(claim) == 1 and claim[0].error is None, claim[0].error

    # Wazuh: Basic auth once, AR with the claims' values only, then logout (7.3, 9.7).
    auth = wazuh.calls("POST", "/security/user/authenticate")
    assert len(auth) == 1 and auth[0].basic_ok and auth[0].query == {"raw": ["true"]}
    ar = wazuh.calls("PUT", "/active-response")
    assert len(ar) == 1 and ar[0].bearer_ok
    assert ar[0].query == {"agents_list": [TEST_AGENT_ID]}
    assert ar[0].body == {"command": "!reflex-fw",
                          "arguments": ["add", claims["run_id"], str(claims["block_until"])],
                          "alert": {"data": {"srcip": SRCIP}}}
    logout = wazuh.calls("DELETE", "/security/user/authenticate")
    assert len(logout) == 1 and logout[0].bearer_ok

    # ADV-N8N-18: claim and callback tokens (verified above with the engine ring).
    c = claim[0].claims
    assert c["iss"] == "n8n-reflex" and c["aud"] == "reflex-engine-claim"
    assert c["jti"] == "claim:" + claims["jti"] and c["dispatch_jti"] == claims["jti"]
    assert c["nbf"] == c["iat"] - 30 and c["exp"] == c["iat"] + 120
    assert c["purpose"] == "act" and c["run_id"] == claims["run_id"]
    assert c["rollback_token"] == claims["rollback_token"]
    k = cb.claims
    assert k["aud"] == "reflex-engine-callback" and k["jti"] == "cb:" + claims["jti"]
    assert k["nbf"] == k["iat"] - 30 and k["exp"] == k["iat"] + 120
    assert k["status"] == "succeeded" and k["wazuh_http_status"] == 200
    assert k["affected_agents"] == [TEST_AGENT_ID] and k["failed_agents"] == []
    assert k["rollback_token"] == claims["rollback_token"] and k["purpose"] == "act"
    assert isinstance(k["completed_at"], int)
    _observe("act happy path: engine tokens", 0, None, {},
             claim={x: c[x] for x in ("iss", "aud", "jti", "purpose")},
             claim_nbf_offset=c["nbf"] - c["iat"], claim_lifetime=c["exp"] - c["iat"],
             callback={x: k[x] for x in ("aud", "jti", "status", "wazuh_http_status",
                                         "affected_agents", "failed_agents")})


def test_rollback_sends_the_unblock_body(n8n, provisioned, mocks, dispatch):
    reflex, wazuh = mocks
    claims = dispatch.claims("rollback")
    status, body, _ = _fire(n8n, ROLLBACK, "Bearer " + dispatch.token(claims), "rollback path")
    assert (status, body) == (202, {"status": "accepted"})
    cb = _callback(reflex)[0]
    assert cb.error is None, cb.error
    ar = wazuh.calls("PUT", "/active-response")
    assert len(ar) == 1 and ar[0].query == {"agents_list": [TEST_AGENT_ID]}
    assert ar[0].body == {"command": "!reflex-fw",
                          "arguments": ["unblock", claims["run_id"], "0"],
                          "alert": {"data": {"srcip": SRCIP}}}
    c = reflex.of("claim")[0].claims
    assert c["purpose"] == "rollback" and c["rollback_token"] == claims["rollback_token"]
    assert cb.claims["purpose"] == "rollback" and cb.claims["status"] == "succeeded"


def test_body_values_are_ignored_claims_only_trust(n8n, provisioned, mocks, dispatch):
    """ADV-N8N-07: a body naming another srcip and agent changes nothing."""
    reflex, wazuh = mocks
    claims = dispatch.claims("act")
    status, _, _ = _fire(n8n, ACT, "Bearer " + dispatch.token(claims), "ADV-07 body values",
                         body={"srcip": "198.51.100.1", "agent_id": "002",
                               "payload": {"srcip": "198.51.100.1", "agent_id": "002"}})
    assert status == 202
    _callback(reflex)
    ar = wazuh.calls("PUT", "/active-response")
    assert ar[0].query == {"agents_list": [TEST_AGENT_ID]}
    assert ar[0].body["alert"] == {"data": {"srcip": SRCIP}}


# ------------------------------------------------------ authentication (n8n)
def test_no_header_is_401_from_n8n(n8n, provisioned, mocks):
    """ADV-N8N-01."""
    reflex, wazuh = mocks
    status, _, _ = _fire(n8n, ACT, None, "ADV-01 no header")
    assert status == 401
    _no_side_effects(reflex, wazuh)


@pytest.mark.parametrize("case", ["wrong key", "expired", "nbf in the future", "alg none",
                                  "HS512 with the correct key", "altered signature"])
def test_bad_tokens_are_403(n8n, provisioned, mocks, dispatch, case):
    """ADV-N8N-02, ADV-N8N-03 (algorithm pinned to HS256)."""
    reflex, wazuh = mocks
    now = int(time.time())
    claims = dispatch.claims("act")
    if case == "wrong key":
        token = dispatch.token(claims, key=new_key())
    elif case == "expired":
        token = dispatch.token(dict(claims, iat=now - 400, nbf=now - 430, exp=now - 100))
    elif case == "nbf in the future":
        token = dispatch.token(dict(claims, nbf=now + 300, exp=now + 400))
    elif case == "alg none":
        token = alg_none_token(claims)
    elif case == "HS512 with the correct key":
        token = dispatch.token(claims, algorithm="HS512")
    else:
        good = dispatch.token(claims)
        token = good[:-1] + ("A" if good[-1] != "A" else "B")
    status, _, _ = _fire(n8n, ACT, "Bearer " + token, f"ADV-02/03 {case}")
    assert status == 403  # alg none: n8n's jwtAuth answers 403 "jwt signature is required"
    _no_side_effects(reflex, wazuh)


@pytest.mark.parametrize("scheme", ["Basic", "Token"])
def test_non_bearer_scheme_never_reaches_the_claim(n8n, provisioned, mocks, dispatch, scheme):
    """ADV-N8N-19 (spec 7.3.1): n8n's jwtAuth ignores the scheme word; "Bearer scheme" refuses."""
    reflex, wazuh = mocks
    token = dispatch.token(dispatch.claims("act"))
    status, body, headers = _fire(n8n, ACT, f"{scheme} {token}", f"ADV-19 {scheme} scheme")
    assert status in (401, 403)
    assert (status, body) == (401, {"error": "unauthorized"}), (status, body)
    assert {k.lower(): v for k, v in headers.items()}.get("www-authenticate") == "Bearer"
    _no_side_effects(reflex, wazuh)


def test_removed_dispatch_credential_is_500(n8n, provisioned, mocks, dispatch):
    """ADV-N8N-04: a copy of the act workflow whose jwtAuth credential has been deleted."""
    reflex, wazuh = mocks
    api = n8n.api
    passphrase = new_key()
    st, cred, _ = api.call("POST", "/api/v1/credentials", {
        "name": "reflex-contract-removed", "type": "jwtAuth",
        "data": {"keyType": "passphrase", "secret": passphrase, "algorithm": "HS256"}}, key=True)
    assert st == 200, cred
    st, act, _ = api.call("GET", f"/api/v1/workflows/{provisioned.act_id}", key=True)
    assert st == 200
    nodes = json.loads(json.dumps(act["nodes"]))
    for n in nodes:
        n["id"] = str(uuid.uuid4())
        if n["name"] == "Reflex dispatch":
            n["parameters"]["path"] = "reflex-contract-removed"
            n["webhookId"] = str(uuid.uuid4())
            n["credentials"] = {"jwtAuth": {"id": cred["id"], "name": cred["name"]}}
    st, wf, _ = api.call("POST", "/api/v1/workflows", {
        "name": "reflex-contract-removed-credential", "nodes": nodes,
        "connections": act["connections"], "settings": act["settings"]}, key=True)
    assert st == 200, wf
    try:
        st, body, _ = api.call("POST", f"/api/v1/workflows/{wf['id']}/activate", key=True)
        assert st == 200, body
        time.sleep(1)
        st, body, _ = api.call("DELETE", f"/api/v1/credentials/{cred['id']}", key=True)
        assert st == 200, body
        token = dispatch.token(dispatch.claims("act"), key=passphrase)
        status, _, _ = _fire(n8n, "reflex-contract-removed", "Bearer " + token,
                             "ADV-04 credential removed")
        assert status == 500
        _no_side_effects(reflex, wazuh)
    finally:
        api.call("POST", f"/api/v1/workflows/{wf['id']}/deactivate", key=True)
        api.call("DELETE", f"/api/v1/workflows/{wf['id']}", key=True)


# ------------------------------------------------------------- claim checks
@pytest.mark.parametrize("path, purpose, aud", [(ACT, "act", "reflex-p1-rollback"),
                                                (ROLLBACK, "rollback", "reflex-p1-act")])
def test_audience_of_the_other_workflow_is_422(n8n, provisioned, mocks, dispatch, path,
                                               purpose, aud):
    """ADV-N8N-05."""
    reflex, wazuh = mocks
    claims = dict(dispatch.claims(purpose), aud=aud)
    status, body, _ = _fire(n8n, path, "Bearer " + dispatch.token(claims),
                            f"ADV-05 aud {aud} to {path}")
    assert (status, body) == (422, {"error": "invalid_claims"})
    _no_side_effects(reflex, wazuh)


@pytest.mark.parametrize("case", ["exp - iat = 301", "purpose rollback on act",
                                  "rollback_token upper case", "jti too short",
                                  "jti bad character", "run_id not a UUID", "iss wrong",
                                  "block_until a string"])
def test_claims_valid_refusals_are_422(n8n, provisioned, mocks, dispatch, case):
    """ADV-N8N-06 (spec 7.3 "Claims valid")."""
    reflex, wazuh = mocks
    c = dispatch.claims("act")
    override = {"exp - iat = 301": {"exp": c["iat"] + 301},
                "purpose rollback on act": {"purpose": "rollback"},
                "rollback_token upper case": {"rollback_token": c["rollback_token"].upper()},
                "jti too short": {"jti": "abc123"},
                "jti bad character": {"jti": "a" * 30 + "!"},
                "run_id not a UUID": {"run_id": "not-a-uuid"},
                "iss wrong": {"iss": "someone"},
                "block_until a string": {"block_until": str(c["block_until"])}}[case]
    status, body, _ = _fire(n8n, ACT, "Bearer " + dispatch.token(dict(c, **override)),
                            f"ADV-06 {case}")
    assert (status, body) == (422, {"error": "invalid_claims"})
    _no_side_effects(reflex, wazuh)


@pytest.mark.parametrize("agent", ["008", "000", "8", "008&x=1", "12345", "001 ", "0001"])
def test_independent_agent_checks_are_422(n8n, provisioned, mocks, dispatch, agent):
    """ADV-N8N-08: only the configured test agent passes."""
    reflex, wazuh = mocks
    claims = dict(dispatch.claims("act"), agent_id=agent)
    status, body, _ = _fire(n8n, ACT, "Bearer " + dispatch.token(claims),
                            f"ADV-08 agent {agent!r}")
    assert (status, body) == (422, {"error": "rejected"})
    _no_side_effects(reflex, wazuh)


@pytest.mark.parametrize("srcip", ESTATE + ["::ffff:203.0.113.10", "0:0:0:0:0:ffff:a8e7:4905",
                                            "::FFFF:203.0.113.10", "203.0.113.256",
                                            "not-an-ip"])
def test_independent_srcip_checks_are_422(n8n, provisioned, mocks, dispatch, srcip):
    """ADV-N8N-09: estate IPs and every IPv4-mapped spelling (A-36)."""
    reflex, wazuh = mocks
    claims = dict(dispatch.claims("act"), srcip=srcip)
    status, body, _ = _fire(n8n, ACT, "Bearer " + dispatch.token(claims),
                            f"ADV-09 srcip {srcip}")
    assert (status, body) == (422, {"error": "rejected"})
    _no_side_effects(reflex, wazuh)


def test_ipv6_srcip_passes_the_independent_checks(n8n, provisioned, mocks, dispatch):
    reflex, wazuh = mocks
    claims = dict(dispatch.claims("act"), srcip="2001:db8::77")
    status, _, _ = _fire(n8n, ACT, "Bearer " + dispatch.token(claims), "IPv6 srcip accepted")
    assert status == 202
    _callback(reflex)
    assert wazuh.calls("PUT", "/active-response")[0].body["alert"]["data"]["srcip"] == \
        "2001:db8::77"


# ------------------------------------------------------------- claim answers
@pytest.mark.parametrize("answer", [409, 403, 500, "302"])
def test_claim_refused_or_redirected_is_409_and_no_wazuh_call(n8n, provisioned, mocks,
                                                              dispatch, answer):
    """ADV-N8N-10 (answered cases), ADV-N8N-20 claim case: a 302 is not followed."""
    reflex, wazuh = mocks
    reflex.claim_mode = answer
    status, body, _ = _fire(n8n, ACT, "Bearer " + dispatch.token(dispatch.claims("act")),
                            f"ADV-10/20 claim answers {answer}")
    assert (status, body) == (409, {"error": "claim_refused"})
    claims = reflex.of("claim")
    assert len(claims) == 1 and claims[0].error is None
    time.sleep(1)
    assert reflex.of("claim") == claims, "the redirect was followed or the claim retried"
    assert wazuh.calls() == [] and reflex.of("callback") == []


def test_claim_timeout_is_503_never_an_empty_200(n8n, provisioned, mocks, dispatch):
    """ADV-N8N-10 timeout case (spec 7.3.1 rule 4)."""
    reflex, wazuh = mocks
    reflex.claim_mode = ("hang", 7, 200)
    started = time.monotonic()
    status, body, _ = _fire(n8n, ACT, "Bearer " + dispatch.token(dispatch.claims("act")),
                            "ADV-10 claim timeout")
    elapsed = time.monotonic() - started
    assert (status, body) == (503, {"error": "claim_unreachable"})
    assert 4.5 <= elapsed < 7, elapsed
    assert len(reflex.of("claim")) == 1
    time.sleep(3)
    assert wazuh.calls() == [] and reflex.of("callback") == []


# ------------------------------------------------------- Wazuh and callbacks
@pytest.mark.parametrize("mode, http", [("401", 401), ("302", 302)])
def test_wazuh_auth_failure_reports_wazuh_auth_failed(n8n, provisioned, mocks, dispatch,
                                                      mode, http):
    """ADV-N8N-20 auth case and 7.3 "Result auth failed": no AR call, redirect not followed."""
    reflex, wazuh = mocks
    wazuh.auth_mode = mode
    claims = dispatch.claims("act")
    status, _, _ = _fire(n8n, ACT, "Bearer " + dispatch.token(claims), f"Wazuh auth {mode}")
    assert status == 202
    cb = _callback(reflex)[0]
    assert cb.error is None, cb.error
    k = cb.claims
    assert (k["status"], k["error"], k["wazuh_http_status"]) == ("failed", "wazuh_auth_failed",
                                                                 http)
    assert k["affected_agents"] == [] and k["failed_agents"] == []
    assert k["rollback_token"] == claims["rollback_token"]
    assert wazuh.calls("PUT") == []
    assert len(wazuh.calls("POST")) == 1


def test_ar_with_no_affected_agent_is_failed_with_failed_agents(n8n, provisioned, mocks,
                                                                dispatch):
    reflex, wazuh = mocks
    wazuh.ar_mode = "zero"
    status, _, _ = _fire(n8n, ACT, "Bearer " + dispatch.token(dispatch.claims("act")),
                         "AR zero affected")
    assert status == 202
    k = _callback(reflex)[0].claims
    assert k["status"] == "failed" and k["wazuh_http_status"] == 200
    assert k["affected_agents"] == [] and k["failed_agents"] == [TEST_AGENT_ID]
    assert k["error"] == "AR command was not sent to any agent"


@pytest.mark.parametrize("mode", [("delay", 35), "reset"], ids=["ar-timeout", "ar-reset"])
def test_ar_outcome_unknown_stays_roll_back_able(n8n, provisioned, mocks, dispatch, mode):
    """W-A17-01 (AR held beyond 30 s) and W-A17-02 (connection reset), Appendix A A-17."""
    reflex, wazuh = mocks
    wazuh.ar_mode = mode
    claims = dispatch.claims("act")
    status, body, _ = _fire(n8n, ACT, "Bearer " + dispatch.token(claims),
                            f"W-A17 AR {mode}")
    assert (status, body) == (202, {"status": "accepted"})
    cb = _callback(reflex, timeout=60)[0]
    assert cb.error is None, cb.error
    k = cb.claims
    assert (k["status"], k["wazuh_http_status"], k["error"]) == ("failed", 0,
                                                                 "wazuh_outcome_unknown")
    assert k["affected_agents"] == [TEST_AGENT_ID] and k["failed_agents"] == []
    assert k["rollback_token"] == claims["rollback_token"]
    assert len(wazuh.calls("PUT", "/active-response")) == 1


def test_callback_retried_on_503_with_the_same_token(n8n, provisioned, mocks, dispatch):
    """AT-069 503 case, W-A28-05: three 503s then 200 is four attempts, 2/4/8 s apart."""
    reflex, wazuh = mocks
    reflex.callback_script = [503, 503, 503, 200]
    status, _, _ = _fire(n8n, ACT, "Bearer " + dispatch.token(dispatch.claims("act")),
                         "callback 503 x3 then 200")
    assert status == 202
    cbs = _callback(reflex, count=4, timeout=60)
    time.sleep(2)
    cbs = reflex.of("callback")
    assert [c.status for c in cbs] == [503, 503, 503, 200]
    assert all(c.error is None for c in cbs)
    assert len({json.dumps(c.claims, sort_keys=True) for c in cbs}) == 1, "token changed"
    gaps = [b.at - a.at for a, b in zip(cbs, cbs[1:], strict=False)]
    for gap, wait in zip(gaps, (2, 4, 8), strict=True):
        assert wait - 0.5 <= gap <= wait + 3, gaps
    _observe("callback retry timing", 0, None, {}, gaps=[round(g, 2) for g in gaps])


@pytest.mark.parametrize("answer", [409, 403, 422])
def test_callback_4xx_is_not_retried(n8n, provisioned, mocks, dispatch, answer):
    """W-A28-05 / A-18: a 409 duplicate (or any 4xx) ends after one attempt."""
    reflex, wazuh = mocks
    reflex.callback_script = [answer, 200]
    status, _, _ = _fire(n8n, ACT, "Bearer " + dispatch.token(dispatch.claims("act")),
                         f"callback {answer} not retried")
    assert status == 202
    _callback(reflex)
    time.sleep(4)
    assert [c.status for c in reflex.of("callback")] == [answer]


def test_provisioned_record_matches_the_committed_templates(provisioned: Provisioned):
    """The session ran the committed templates (not a scratch copy)."""
    assert os.environ.get("REFLEX_N8N_TEMPLATE_DIR") in (None, str(ROOT / "n8n" / "workflows"))
    for name in ("reflex-p1-act.json", "reflex-p1-rollback.json"):
        assert (provisioned.exports / name).is_file()
