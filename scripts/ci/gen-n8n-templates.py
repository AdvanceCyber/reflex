#!/usr/bin/env python3
"""Generate the two n8n workflow templates (spec 7.3, 7.3.1, 7.4) [REQ-N8N-001..010].

Usage:
    scripts/ci/gen-n8n-templates.py [--out <dir>]   write the templates (default n8n/workflows)
    scripts/ci/gen-n8n-templates.py --check         exit 1 if the committed files differ

Writes ``reflex-p1-act.template.json`` and ``reflex-p1-rollback.template.json``. The
committed JSON files are the provisioning source (7.6); this script is their single
source of truth, so edit it and regenerate rather than editing the JSON by hand.
``tests/ci/test_gen_n8n_templates.py`` asserts that regeneration is byte-identical.

Deterministic by construction: node IDs and webhook IDs are UUIDv5 under a fixed
namespace, node and connection order is fixed, JSON is written with indent 2,
ASCII only and a trailing newline. No clock, randomness or environment is read.

Parameter spellings are the n8n 2.20.9 ones recorded by preflight P-05.1/P-05.2
(JWT node v1: ``token``, ``useJson``, ``claimsJson``, singular ``algorithm``; verify
output ``$json.payload``, which replaces the item; sign output ``$json.token``;
HTTP Request v4.4 with full response, never-error and text responses in
``$json.data``). The ``@@...@@`` tokens are filled by ``provision_n8n_reflex.py``.

The "Verify dispatch" node's ``token`` parameter is the n8n expression of spec 7.3
over the request header (the bearer value after ``Bearer ``, safe because the
"Bearer scheme" IF has passed). It is not a key or token literal; the repository's
gitleaks allow for it is scoped to the two template paths and that expression.
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = ROOT / "n8n" / "workflows"
NS = uuid.UUID("6f1e2a52-7d1c-4c55-9a43-52454658a018")  # fixed namespace: stable node IDs
# Spec 7.3 "Verify dispatch": the JWT node's verify input (P-05.2 parameter name).
VERIFY_INPUT_PARAM = "token"
VERIFY_INPUT_EXPR = "={{ $json.headers.authorization.slice(7) }}"


def nid(purpose: str, name: str) -> str:
    return str(uuid.uuid5(NS, f"{purpose}/{name}"))


CFG = "$('Config').first().json"
P = f"{CFG}.payload"
C = f"{CFG}.Config"


def http_options(timeout: int) -> dict:
    return {
        "allowUnauthorizedCerts": False,
        "redirect": {"redirect": {"followRedirects": False}},
        "response": {"response": {"fullResponse": True, "neverError": True,
                                  "responseFormat": "text"}},
        "timeout": timeout,
    }


def respond(code: int, body: dict, headers: list | None = None) -> dict:
    opts: dict = {"responseCode": code}
    if headers:
        opts["responseHeaders"] = {"entries": headers}
    return {"respondWith": "json", "responseBody": json.dumps(body, separators=(",", ":")),
            "options": opts}


def if_params(conditions: list[dict]) -> dict:
    return {
        "conditions": {
            "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict",
                        "version": 3},
            "conditions": conditions,
            "combinator": "and",
        },
        "options": {},
    }


def cond(cid: str, left: str, op_type: str, operation: str, right: object = "") -> dict:
    c: dict = {"id": cid, "leftValue": left, "rightValue": right,
               "operator": {"type": op_type, "operation": operation}}
    if op_type == "boolean" or operation in ("notEmpty", "empty"):
        c["operator"]["singleValue"] = True
    return c


def s(expr: str) -> str:
    """String(<expr> ?? '') so the strict IF never sees a non-string."""
    return f"={{{{ String({expr} ?? '') }}}}"


def build(purpose: str) -> dict:
    act = purpose == "act"
    path = "reflex-p1-act" if act else "reflex-p1-rollback"
    name = "Reflex P1 Act" if act else "Reflex P1 Rollback"
    ar_first = "'add'" if act else "'unblock'"
    ar_third = "String(p.block_until)" if act else "'0'"
    nodes: list[dict] = []
    conns: dict[str, dict] = {}

    def node(nm: str, ntype: str, version: float, params: dict, pos: tuple[int, int],
             **extra) -> None:
        n = {"id": nid(purpose, nm), "name": nm, "type": f"n8n-nodes-base.{ntype}",
             "typeVersion": version, "position": list(pos), "parameters": params}
        n.update(extra)
        nodes.append(n)

    def link(src: str, dst: str, output: int = 0) -> None:
        outs = conns.setdefault(src, {"main": []})["main"]
        while len(outs) <= output:
            outs.append([])
        outs[output].append({"node": dst, "type": "main", "index": 0})

    dispatch_cred = {"jwtAuth": {"id": "@@CRED_DISPATCH_ID@@", "name": "@@CRED_DISPATCH_NAME@@"}}
    engine_cred = {"jwtAuth": {"id": "@@CRED_ENGINE_ID@@", "name": "@@CRED_ENGINE_NAME@@"}}
    ca_cred = {"httpSslAuth": {"id": "@@CRED_WAZUH_CA_ID@@", "name": "@@CRED_WAZUH_CA_NAME@@"}}
    basic_cred = {"httpBasicAuth": {"id": "@@CRED_WAZUH_ID@@", "name": "@@CRED_WAZUH_NAME@@"}}

    # ---------------------------------------------------------------- intake
    node("Reflex dispatch", "webhook", 2.1, {
        "httpMethod": "POST", "path": path, "authentication": "jwtAuth",
        "responseMode": "responseNode", "options": {}},
        (0, 300), credentials=dispatch_cred, webhookId=nid(purpose, "webhook-id"))
    node("Bearer scheme", "if", 2.3, if_params([
        cond("bearer", s("$json.headers.authorization"), "string", "regex",
             r"^Bearer [A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")]), (220, 300))
    node("401 scheme", "respondToWebhook", 1.5,
         respond(401, {"error": "unauthorized"}, [{"name": "WWW-Authenticate", "value": "Bearer"}]),
         (440, 520))
    node("Verify dispatch", "jwt", 1, {
        "operation": "verify",
        VERIFY_INPUT_PARAM: VERIFY_INPUT_EXPR,
        "options": {"algorithm": "HS256", "ignoreExpiration": False, "ignoreNotBefore": False,
                    "clockTolerance": 0}},
        (440, 300), credentials=dispatch_cred, onError="continueErrorOutput")
    node("403 token", "respondToWebhook", 1.5, respond(403, {"error": "invalid_token"}),
         (660, 520))
    node("Config", "set", 3.4, {
        "mode": "manual", "includeOtherFields": True, "include": "all",
        "assignments": {"assignments": [
            {"id": nid(purpose, "config-value"), "name": "Config", "type": "object",
             "value": "@@CONFIG_JSON@@"}]},
        "options": {}}, (660, 300))
    pl = "$json.payload"
    node("Claims valid", "if", 2.3, if_params([
        cond("iss", s(f"{pl}.iss"), "string", "equals", "reflex"),
        cond("aud", s(f"{pl}.aud"), "string", "equals", path),
        cond("lifetime", f"={{{{ Number({pl}.exp) - Number({pl}.iat) }}}}", "number", "lte", 300),
        cond("purpose", s(f"{pl}.purpose"), "string", "equals", purpose),
        cond("jti", s(f"{pl}.jti"), "string", "regex", r"^[A-Za-z0-9_-]{22,64}$"),
        cond("run_id", s(f"{pl}.run_id"), "string", "regex",
             r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
        cond("agent", s(f"{pl}.agent_id"), "string", "notEmpty"),
        cond("srcip", s(f"{pl}.srcip"), "string", "notEmpty"),
        cond("rollback_token", s(f"{pl}.rollback_token"), "string", "regex", r"^[0-9a-f]{64}$"),
        cond("block_until",
             f"={{{{ typeof {pl}.block_until === 'number' && "
             f"Number.isFinite({pl}.block_until) }}}}",
             "boolean", "true"),
    ]), (880, 300))
    node("422 claims", "respondToWebhook", 1.5, respond(422, {"error": "invalid_claims"}),
         (1100, 520))
    ipv4 = (r"^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}"
            r"(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$")
    ip_ok = ("={{ (() => { const ip = String($json.payload.srcip ?? ''); "
             f"return /{ipv4}/.test(ip) || "
             "(/^[0-9A-Fa-f:]{2,39}$/.test(ip) && ip.includes(':')); "
             "})() }}")
    node("Independent checks", "if", 2.3, if_params([
        cond("agent_shape", s(f"{pl}.agent_id"), "string", "regex", r"^[0-9]{3,5}$"),
        cond("agent_pinned", s(f"{pl}.agent_id"), "string", "equals",
             "={{ String($json.Config.test_agent_id ?? '') }}"),
        cond("agent_not_manager", s(f"{pl}.agent_id"), "string", "notEquals", "000"),
        cond("srcip_shape", ip_ok, "boolean", "true"),
        cond("srcip_not_mapped",
             "={{ !/^(?:0{0,4}:)+ffff:/i.test(String($json.payload.srcip ?? '')) }}",
             "boolean", "true"),
        cond("srcip_not_estate",
             "={{ !(Array.isArray($json.Config.estate_ips) ? $json.Config.estate_ips : [])"
             ".includes(String($json.payload.srcip ?? '')) }}",
             "boolean", "true"),
    ]), (1100, 300))
    node("422 checks", "respondToWebhook", 1.5, respond(422, {"error": "rejected"}), (1320, 520))

    # ----------------------------------------------------------------- claim
    claim_claims = (
        "={{ (() => { const p = " + P + "; const now = Math.floor(Date.now() / 1000); "
        "return JSON.stringify({ iss: 'n8n-reflex', aud: 'reflex-engine-claim', "
        "jti: 'claim:' + p.jti, iat: now, nbf: now - 30, exp: now + 120, run_id: p.run_id, "
        f"purpose: '{purpose}', dispatch_jti: p.jti, rollback_token: p.rollback_token }}); "
        "})() }}")
    node("Sign claim", "jwt", 1, {
        "operation": "sign", "useJson": True, "claimsJson": claim_claims,
        "options": {"algorithm": "HS256"}},
        (1320, 300), credentials=engine_cred, onError="continueErrorOutput")
    node("Claim", "httpRequest", 4.4, {
        "method": "POST",
        "url": f"={{{{ {C}.reflex_base_url }}}}/api/engine/claim",
        "authentication": "none",
        "sendHeaders": True,
        "headerParameters": {"parameters": [
            {"name": "Authorization", "value": "=Bearer {{ $json.token }}"}]},
        "sendBody": True, "specifyBody": "json", "jsonBody": "{}",
        "options": http_options(5000)},
        (1540, 300), onError="continueErrorOutput")
    node("503 claim", "respondToWebhook", 1.5, respond(503, {"error": "claim_unreachable"}),
         (1760, 620))
    node("Claim 200", "if", 2.3, if_params([
        cond("status", "={{ Number($json.statusCode) }}", "number", "equals", 200)]),
         (1760, 300))
    node("409 claim", "respondToWebhook", 1.5, respond(409, {"error": "claim_refused"}),
         (1980, 520))
    node("202 accepted", "respondToWebhook", 1.5, respond(202, {"status": "accepted"}),
         (1980, 300))

    # ----------------------------------------------------------------- Wazuh
    node("Wazuh auth", "httpRequest", 4.4, {
        "method": "POST",
        "url": f"={{{{ {C}.wazuh_base_url }}}}/security/user/authenticate?raw=true",
        "authentication": "genericCredentialType", "genericAuthType": "httpBasicAuth",
        "provideSslCertificates": True,
        "options": http_options(10000)},
        (2200, 300), credentials={**basic_cred, **ca_cred}, onError="continueErrorOutput")
    node("Auth 200", "if", 2.3, if_params([
        cond("status", "={{ Number($json.statusCode) }}", "number", "equals", 200),
        cond("jwt_shape", "={{ String($json.data ?? '') }}", "string", "regex",
             r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")]), (2420, 300))
    ar_body = (
        "={{ (() => { const p = " + P + "; return JSON.stringify({ command: '!reflex-fw', "
        f"arguments: [{ar_first}, p.run_id, {ar_third}], "
        "alert: { data: { srcip: p.srcip } } }); "
        "})() }}")
    node("Wazuh AR", "httpRequest", 4.4, {
        "method": "PUT",
        "url": f"={{{{ {C}.wazuh_base_url }}}}/active-response?agents_list={{{{ {P}.agent_id }}}}",
        "authentication": "none",
        "provideSslCertificates": True,
        "sendHeaders": True,
        "headerParameters": {"parameters": [
            {"name": "Authorization", "value": "=Bearer {{ $json.data }}"}]},
        "sendBody": True, "specifyBody": "json", "jsonBody": ar_body,
        "options": http_options(30000)},
        (2640, 200), credentials=ca_cred, onError="continueErrorOutput")
    parse = ("let b = null; "
             "try { b = JSON.parse(String($json.data ?? '')); } catch (e) { b = null; } "
             "const d = (b && typeof b === 'object' && b.data && typeof b.data === 'object') "
             "? b.data : {};")
    node("Result", "set", 3.4, {
        "mode": "manual", "includeOtherFields": False, "include": "all",
        "assignments": {"assignments": [
            {"id": nid(purpose, "r-status"), "name": "status", "type": "string",
             "value": "={{ (() => { " + parse + " return (Number($json.statusCode) === 200 && "
                      "Number(d.total_affected_items) >= 1) ? 'succeeded' : 'failed'; })() }}"},
            {"id": nid(purpose, "r-http"), "name": "wazuh_http_status", "type": "number",
             "value": "={{ Number($json.statusCode) || 0 }}"},
            {"id": nid(purpose, "r-affected"), "name": "affected_agents", "type": "array",
             "value": "={{ (() => { " + parse + " return Array.isArray(d.affected_items) "
                      "? d.affected_items.map(String) : []; })() }}"},
            {"id": nid(purpose, "r-failed"), "name": "failed_agents", "type": "array",
             "value": "={{ (() => { " + parse + " return Array.isArray(d.failed_items) "
                      "? [].concat(...d.failed_items.map(f => (f && Array.isArray(f.id)) ? f.id "
                      ": [f && f.id])).filter(v => v !== undefined && v !== null).map(String) "
                      ": []; })() }}"},
            {"id": nid(purpose, "r-error"), "name": "error", "type": "string",
             "value": "={{ (() => { " + parse + " return String((b && b.message) || '')"
                      ".slice(0, 200); })() }}"},
            {"id": nid(purpose, "r-done"), "name": "completed_at", "type": "number",
             "value": "={{ Math.floor(Date.now() / 1000) }}"},
        ]},
        "options": {}}, (2860, 200))
    node("Result unknown", "set", 3.4, {
        "mode": "manual", "includeOtherFields": False, "include": "all",
        "assignments": {"assignments": [
            {"id": nid(purpose, "u-status"), "name": "status", "type": "string",
             "value": "failed"},
            {"id": nid(purpose, "u-http"), "name": "wazuh_http_status", "type": "number",
             "value": 0},
            {"id": nid(purpose, "u-affected"), "name": "affected_agents", "type": "array",
             "value": f"={{{{ [String({P}.agent_id)] }}}}"},
            {"id": nid(purpose, "u-failed"), "name": "failed_agents", "type": "array",
             "value": "={{ [] }}"},
            {"id": nid(purpose, "u-error"), "name": "error", "type": "string",
             "value": "wazuh_outcome_unknown"},
            {"id": nid(purpose, "u-done"), "name": "completed_at", "type": "number",
             "value": "={{ Math.floor(Date.now() / 1000) }}"},
        ]},
        "options": {}}, (2860, 420))
    node("Result auth failed", "set", 3.4, {
        "mode": "manual", "includeOtherFields": False, "include": "all",
        "assignments": {"assignments": [
            {"id": nid(purpose, "a-status"), "name": "status", "type": "string",
             "value": "failed"},
            {"id": nid(purpose, "a-http"), "name": "wazuh_http_status", "type": "number",
             "value": "={{ Number($json.statusCode) || 0 }}"},
            {"id": nid(purpose, "a-affected"), "name": "affected_agents", "type": "array",
             "value": "={{ [] }}"},
            {"id": nid(purpose, "a-failed"), "name": "failed_agents", "type": "array",
             "value": "={{ [] }}"},
            {"id": nid(purpose, "a-error"), "name": "error", "type": "string",
             "value": "wazuh_auth_failed"},
            {"id": nid(purpose, "a-done"), "name": "completed_at", "type": "number",
             "value": "={{ Math.floor(Date.now() / 1000) }}"},
        ]},
        "options": {}}, (2640, 620))
    node("Wazuh logout", "httpRequest", 4.4, {
        "method": "DELETE",
        "url": f"={{{{ {C}.wazuh_base_url }}}}/security/user/authenticate",
        "authentication": "none",
        "provideSslCertificates": True,
        "sendHeaders": True,
        "headerParameters": {"parameters": [
            {"name": "Authorization",
             "value": "=Bearer {{ $('Wazuh auth').first().json.data }}"}]},
        "options": http_options(10000)},
        (3080, 200), credentials=ca_cred, onError="continueErrorOutput")

    # -------------------------------------------------------------- callback
    cb_claims = (
        "={{ (() => { const p = " + P + "; "
        "const r = $('Result').isExecuted ? $('Result').first().json : $json; "
        "const now = Math.floor(Date.now() / 1000); "
        "return JSON.stringify({ iss: 'n8n-reflex', aud: 'reflex-engine-callback', "
        "jti: 'cb:' + p.jti, iat: now, nbf: now - 30, exp: now + 120, run_id: p.run_id, "
        f"purpose: '{purpose}', dispatch_jti: p.jti, status: r.status, "
        "wazuh_http_status: r.wazuh_http_status, affected_agents: r.affected_agents, "
        "failed_agents: r.failed_agents, error: r.error, rollback_token: p.rollback_token, "
        "completed_at: r.completed_at }); })() }}")
    node("Sign callback", "jwt", 1, {
        "operation": "sign", "useJson": True, "claimsJson": cb_claims,
        "options": {"algorithm": "HS256"}},
        (3300, 300), credentials=engine_cred)

    def callback(n: int, pos: tuple[int, int], last: bool = False) -> None:
        extra = {} if last else {"onError": "continueErrorOutput"}
        node(f"Callback {n}", "httpRequest", 4.4, {
            "method": "POST",
            "url": f"={{{{ {C}.reflex_base_url }}}}/api/engine/callback",
            "authentication": "none",
            "sendHeaders": True,
            "headerParameters": {"parameters": [
                {"name": "Authorization",
                 "value": "=Bearer {{ $('Sign callback').first().json.token }}"}]},
            "sendBody": True, "specifyBody": "json", "jsonBody": "{}",
            "options": http_options(8000)}, pos, **extra)

    def retry(n: int, pos: tuple[int, int]) -> None:
        node(f"Retry {n}", "if", 2.3, if_params([
            cond("retry", "={{ !$json.statusCode || Number($json.statusCode) >= 500 }}",
                 "boolean", "true")]), pos)

    def wait(sec: int, pos: tuple[int, int]) -> None:
        node(f"Wait {sec} s", "wait", 1.1, {"resume": "timeInterval", "amount": sec,
                                            "unit": "seconds"}, pos,
             webhookId=nid(purpose, f"wait-{sec}"))

    callback(1, (3520, 300))
    retry(1, (3740, 300))
    wait(2, (3960, 300))
    callback(2, (4180, 300))
    retry(2, (4400, 300))
    wait(4, (4620, 300))
    callback(3, (4840, 300))
    retry(3, (5060, 300))
    wait(8, (5280, 300))
    callback(4, (5500, 300), last=True)

    # ----------------------------------------------------------- connections
    link("Reflex dispatch", "Bearer scheme")
    link("Bearer scheme", "Verify dispatch", 0)
    link("Bearer scheme", "401 scheme", 1)
    link("Verify dispatch", "Config", 0)
    link("Verify dispatch", "403 token", 1)
    link("Config", "Claims valid")
    link("Claims valid", "Independent checks", 0)
    link("Claims valid", "422 claims", 1)
    link("Independent checks", "Sign claim", 0)
    link("Independent checks", "422 checks", 1)
    link("Sign claim", "Claim", 0)
    link("Sign claim", "503 claim", 1)
    link("Claim", "Claim 200", 0)
    link("Claim", "503 claim", 1)
    link("Claim 200", "202 accepted", 0)
    link("Claim 200", "409 claim", 1)
    link("202 accepted", "Wazuh auth")
    link("Wazuh auth", "Auth 200", 0)
    link("Wazuh auth", "Result auth failed", 1)
    link("Auth 200", "Wazuh AR", 0)
    link("Auth 200", "Result auth failed", 1)
    link("Wazuh AR", "Result", 0)
    link("Wazuh AR", "Result unknown", 1)
    link("Result", "Wazuh logout")
    link("Wazuh logout", "Sign callback", 0)
    link("Wazuh logout", "Sign callback", 1)
    link("Result unknown", "Sign callback")
    link("Result auth failed", "Sign callback")
    link("Sign callback", "Callback 1")
    for n in (1, 2, 3):
        link(f"Callback {n}", f"Retry {n}", 0)
        link(f"Callback {n}", f"Retry {n}", 1)
    link("Retry 1", "Wait 2 s", 0)
    link("Wait 2 s", "Callback 2")
    link("Retry 2", "Wait 4 s", 0)
    link("Wait 4 s", "Callback 3")
    link("Retry 3", "Wait 8 s", 0)
    link("Wait 8 s", "Callback 4")

    return {
        "name": name,
        "nodes": nodes,
        "connections": conns,
        "settings": {
            "executionOrder": "v1",
            "saveDataSuccessExecution": "none",
            "saveDataErrorExecution": "none",
            "saveManualExecutions": False,
            "saveExecutionProgress": False,
            "executionTimeout": 120,
            "timezone": "UTC",
            "callerPolicy": "workflowsFromSameOwner",
        },
    }


TEMPLATES = (("act", "reflex-p1-act.template.json"),
             ("rollback", "reflex-p1-rollback.template.json"))


def render(purpose: str) -> str:
    """The exact bytes (as text) of one template file."""
    return json.dumps(build(purpose), indent=2, ensure_ascii=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT,
                    help="directory to write into (default: n8n/workflows)")
    ap.add_argument("--check", action="store_true",
                    help="compare with the files in --out instead of writing; exit 1 on drift")
    args = ap.parse_args(argv)
    if not args.out.is_dir():
        print(f"gen-n8n-templates: no such directory: {args.out}", file=sys.stderr)
        return 2
    drift = 0
    for purpose, fname in TEMPLATES:
        text = render(purpose)
        target = args.out / fname
        if args.check:
            current = target.read_text(encoding="utf-8") if target.is_file() else None
            if current != text:
                print(f"gen-n8n-templates: {fname} differs from the generator output")
                drift = 1
            continue
        target.write_text(text, encoding="utf-8")
        print(f"gen-n8n-templates: wrote {fname} ({len(json.loads(text)['nodes'])} nodes)")
    if args.check and not drift:
        print("gen-n8n-templates: committed templates match the generator")
    return drift


if __name__ == "__main__":
    sys.exit(main())
