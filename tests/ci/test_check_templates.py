"""scripts/ci/check-templates.sh enforces the 7.1, 7.3.1 and 7.4 template rules (WP-18).

[REQ-N8N-001, REQ-N8N-004, REQ-N8N-005, REQ-N8N-008, REQ-N8N-010, REQ-DSP-004]

Each rule is shown to fire on a broken copy of a synthetic workflow and to stay
quiet on the unbroken one. The committed templates must exist and pass the script.
The synthetic workflow has no "token" parameter on "Verify dispatch", so its clean
run reports exactly the R6 problem and nothing else; every other test checks that
the mutation adds its own problem.
"""

from __future__ import annotations

import copy
import json
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.wp18]

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci" / "check-templates.sh"
WORKFLOWS = ROOT / "n8n" / "workflows"
SETTINGS = {
    "executionOrder": "v1", "saveDataSuccessExecution": "none", "saveDataErrorExecution": "none",
    "saveManualExecutions": False, "saveExecutionProgress": False, "executionTimeout": 120,
    "timezone": "UTC", "callerPolicy": "workflowsFromSameOwner",
}
R6 = "node 'Verify dispatch' lacks its verify-input expression (spec 7.3)"
HTTP_OPTIONS = {"allowUnauthorizedCerts": False,
                "redirect": {"redirect": {"followRedirects": False}}}
CA = {"httpSslAuth": {"id": "1", "name": "CA"}}


def _node(name, ntype, params=None, error_output=False, creds=None):
    n = {"id": name, "name": name, "type": f"n8n-nodes-base.{ntype}", "typeVersion": 1,
         "position": [0, 0], "parameters": params or {}}
    if error_output:
        n["onError"] = "continueErrorOutput"
    if creds:
        n["credentials"] = creds
    return n


def _http(name, wazuh=False):
    params = {"url": "https://example.invalid/", "options": copy.deepcopy(HTTP_OPTIONS)}
    if wazuh:
        params["provideSslCertificates"] = True
    return _node(name, "httpRequest", params, True, CA if wazuh else None)


def _edges(*targets):
    return {"main": [[{"node": t, "type": "main", "index": 0}] if t else [] for t in targets]}


def _workflow() -> dict:
    nodes = [
        _node("Reflex dispatch", "webhook", {"path": "p", "responseMode": "responseNode"}),
        _node("Verify dispatch", "jwt", {"operation": "verify"}, True),
        _node("Sign claim", "jwt", {"operation": "sign"}, True),
        _http("Claim"), _http("Wazuh auth", True), _http("Wazuh AR", True),
        _http("Wazuh logout", True),
        _node("Accepted", "respondToWebhook"), _node("Fail", "respondToWebhook"),
        _http("Callback 1"), _http("Callback 2"), _http("Callback 3"),
        _node("Done", "set"),
    ]
    conns = {
        "Reflex dispatch": _edges("Verify dispatch"),
        "Verify dispatch": _edges("Sign claim", "Fail"),
        "Sign claim": _edges("Claim", "Fail"),
        "Claim": _edges("Wazuh auth", "Fail"),
        "Wazuh auth": _edges("Wazuh AR", "Fail"),
        "Wazuh AR": _edges("Wazuh logout", "Fail"),
        "Wazuh logout": _edges("Accepted", "Accepted"),
        "Accepted": _edges("Callback 1"),
        "Callback 1": _edges("Done", "Callback 2"),
        "Callback 2": _edges("Done", "Callback 3"),
        "Callback 3": _edges("Done", "Done"),
    }
    return {"name": "Reflex P1 Act", "nodes": nodes, "connections": conns,
            "settings": dict(SETTINGS)}


def _nodes(wf):
    return {n["name"]: n for n in wf["nodes"]}


def _run(tmp_path: Path, files: dict[str, object]) -> tuple[int, list[str]]:
    n = 0
    while (tmp_path / f"wf{n}").exists():
        n += 1
    d = tmp_path / f"wf{n}"
    d.mkdir()
    for name, body in files.items():
        text = body if isinstance(body, str) else json.dumps(body, indent=2)
        (d / name).write_text(text, encoding="utf-8")
    proc = subprocess.run(["bash", str(SCRIPT), str(d)], capture_output=True, text=True,
                          check=False, timeout=60)
    _run.stdout = proc.stdout
    lines = [ln.split(": ", 2)[-1] for ln in proc.stdout.splitlines()
             if ln.startswith("check-templates: ") and ": " in ln[len("check-templates: "):]]
    return proc.returncode, lines


def _problems(tmp_path, wf, name="reflex-p1-act.template.json"):
    rc, lines = _run(tmp_path, {name: wf})
    assert rc == (1 if lines else 0)
    return lines


def test_clean_synthetic_workflow_reports_only_the_missing_verify_input(tmp_path):
    assert _problems(tmp_path, _workflow()) == [R6]


def test_verify_input_expression_satisfies_r6(tmp_path):
    wf = _workflow()
    _nodes(wf)["Verify dispatch"]["parameters"]["token"] = "={{ $json.headers.authorization }}"
    rc, lines = _run(tmp_path, {"reflex-p1-act.template.json": wf})
    assert (rc, lines) == (0, [])


def test_r6_rejects_a_literal_value(tmp_path):
    wf = _workflow()
    _nodes(wf)["Verify dispatch"]["parameters"]["token"] = "authorization"
    assert R6 in _problems(tmp_path, wf)


@pytest.mark.parametrize("text, label", [
    ('"notes": "$env.X"', "$env"),
    ('"notes": "process.env.X"', "process.env"),
    ('"notes": "require(\'crypto\')"', "crypto"),
])
def test_f1_forbidden_strings(tmp_path, text, label):
    body = json.dumps(_workflow()).replace('"typeVersion": 1,', text + ', "typeVersion": 1,', 1)
    rc, lines = _run(tmp_path, {"reflex-p1-act.template.json": body})
    assert rc == 1
    assert lines and f"check-templates: {label}: reflex-p1-act.template.json:" in _run.stdout


@pytest.mark.parametrize("ntype", ["code", "function", "functionItem"])
def test_f1_code_nodes(tmp_path, ntype):
    wf = _workflow()
    _nodes(wf)["Done"]["type"] = f"n8n-nodes-base.{ntype}"
    rc, lines = _run(tmp_path, {"reflex-p1-act.template.json": wf})
    assert rc == 1
    assert lines and "check-templates: Code node: reflex-p1-act.template.json:" in _run.stdout


def test_r0_node_type_allowlist(tmp_path):
    wf = _workflow()
    _nodes(wf)["Done"]["type"] = "n8n-nodes-base.executeCommand"
    assert ("node 'Done' has type 'n8n-nodes-base.executeCommand', not one of the 7.1 node "
            "types") in _problems(tmp_path, wf)


def test_r1_follow_redirects_must_be_explicitly_off(tmp_path):
    wf = _workflow()
    del _nodes(wf)["Claim"]["parameters"]["options"]["redirect"]
    assert ("HTTP Request node 'Claim' does not set follow redirects off explicitly"
            in _problems(tmp_path, wf))
    wf = _workflow()
    _nodes(wf)["Callback 2"]["parameters"]["options"]["redirect"]["redirect"][
        "followRedirects"] = True
    assert ("HTTP Request node 'Callback 2' does not set follow redirects off explicitly"
            in _problems(tmp_path, wf))


@pytest.mark.parametrize("name", ["Verify dispatch", "Sign claim", "Claim", "Wazuh auth",
                                  "Wazuh AR", "Wazuh logout", "Callback 1", "Callback 2",
                                  "Callback 3"])
def test_r2_error_output_required_and_connected(tmp_path, name):
    msg = f"node {name!r} has no connected error output (onError continueErrorOutput)"
    wf = _workflow()
    del _nodes(wf)[name]["onError"]
    assert msg in _problems(tmp_path, wf)
    wf = _workflow()
    wf["connections"][name]["main"][1] = []
    assert msg in _problems(tmp_path, wf)


def test_r2_wazuh_logout_is_optional(tmp_path):
    wf = _workflow()
    wf["nodes"] = [n for n in wf["nodes"] if n["name"] != "Wazuh logout"]
    del wf["connections"]["Wazuh logout"]
    wf["connections"]["Wazuh AR"] = _edges("Accepted", "Fail")
    assert _problems(tmp_path, wf) == [R6]


def test_r2_missing_required_node(tmp_path):
    wf = _workflow()
    wf["nodes"] = [n for n in wf["nodes"] if n["name"] != "Callback 3"]
    wf["connections"]["Callback 2"] = _edges("Done", "Done")
    del wf["connections"]["Callback 3"]
    assert "node 'Callback 3' missing" in _problems(tmp_path, wf)


def test_r4_a_path_that_ends_before_a_respond_node(tmp_path):
    wf = _workflow()
    wf["connections"]["Verify dispatch"]["main"][0] = []
    assert ("a path can end at 'Verify dispatch' (output 0) before a Respond node"
            in _problems(tmp_path, wf))


def test_r4_both_if_outputs_must_be_connected(tmp_path):
    wf = _workflow()
    wf["nodes"].append(_node("Fresh?", "if"))
    wf["connections"]["Reflex dispatch"] = _edges("Fresh?")
    wf["connections"]["Fresh?"] = _edges("Verify dispatch")
    assert ("a path can end at 'Fresh?' (output 1) before a Respond node"
            in _problems(tmp_path, wf))


def test_r4_a_node_that_can_fail_needs_an_error_output_before_respond(tmp_path):
    wf = _workflow()
    wf["nodes"].append(_node("Pause", "wait"))
    wf["connections"]["Reflex dispatch"] = _edges("Pause")
    wf["connections"]["Pause"] = _edges("Verify dispatch")
    assert ("node 'Pause' can fail before a Respond node and has no error output"
            in _problems(tmp_path, wf))


def test_r4_nodes_after_respond_are_not_walked_and_one_webhook_is_required(tmp_path):
    wf = _workflow()
    wf["nodes"].append(_node("Second hook", "webhook"))
    assert "expected exactly one Webhook node, found 2" in _problems(tmp_path, wf)


def test_r4_connection_to_unknown_node(tmp_path):
    wf = _workflow()
    wf["connections"]["Sign claim"] = _edges("Ghost", "Fail")
    assert "connection to unknown node 'Ghost'" in _problems(tmp_path, wf)


def test_r5_tls_verification_must_stay_on(tmp_path):
    wf = _workflow()
    _nodes(wf)["Claim"]["parameters"]["options"]["allowUnauthorizedCerts"] = True
    assert any("allowUnauthorizedCerts is not false" in p for p in _problems(tmp_path, wf))


@pytest.mark.parametrize("name", ["Wazuh auth", "Wazuh AR", "Wazuh logout"])
def test_r5_wazuh_nodes_use_the_ca_credential(tmp_path, name):
    msg = f"node {name!r} does not verify TLS through the httpSslAuth credential"
    wf = _workflow()
    del _nodes(wf)[name]["credentials"]
    assert msg in _problems(tmp_path, wf)
    wf = _workflow()
    _nodes(wf)[name]["parameters"]["provideSslCertificates"] = False
    assert msg in _problems(tmp_path, wf)


def test_r7_settings_must_equal_the_7_4_object(tmp_path):
    wf = _workflow()
    wf["settings"]["executionTimeout"] = 300
    assert "settings differ from the 7.4 settings object" in _problems(tmp_path, wf)
    wf = _workflow()
    wf["settings"]["errorWorkflow"] = "abc"
    probs = _problems(tmp_path, wf)
    assert "settings set an errorWorkflow" in probs


def test_exports_get_r0_r5_r7_but_not_the_template_graph_rules(tmp_path):
    wf = _workflow()
    del _nodes(wf)["Claim"]["parameters"]["options"]["redirect"]  # R1: template-only
    wf["connections"]["Verify dispatch"]["main"][0] = []  # R4: template-only
    assert _problems(tmp_path, wf, "reflex-p1-act.json") == []
    _nodes(wf)["Wazuh AR"]["parameters"]["options"]["allowUnauthorizedCerts"] = True
    wf["settings"]["executionTimeout"] = 300
    probs = _problems(tmp_path, wf, "reflex-p1-act.json")
    assert any("allowUnauthorizedCerts" in p for p in probs)
    assert "settings differ from the 7.4 settings object" in probs


def test_config_json_gets_f1_only_and_invalid_json_fails(tmp_path):
    rc, lines = _run(tmp_path, {"config.json": {"test_agent_id": "001"}})
    assert (rc, lines) == (0, [])
    other = tmp_path / "other"
    other.mkdir()
    rc, lines = _run(other, {"broken.json": "{not json"})
    assert rc == 1 and any("not valid JSON" in ln for ln in lines)


def test_committed_config_passes():
    proc = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True, check=False,
                          timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.parametrize("name", ["reflex-p1-act.template.json",
                                  "reflex-p1-rollback.template.json"])
def test_committed_templates_exist(name):
    assert (WORKFLOWS / name).is_file(), f"n8n/workflows/{name} is not committed"


# ----------------------------------------- committed templates, one broken copy per rule
def _committed(name="reflex-p1-act.template.json") -> dict:
    return json.loads((WORKFLOWS / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", ["reflex-p1-act.template.json",
                                  "reflex-p1-rollback.template.json"])
def test_committed_template_passes_on_its_own(tmp_path, name):
    rc, lines = _run(tmp_path, {name: _committed(name)})
    assert (rc, lines) == (0, [])


def _break_f1(wf):
    _nodes(wf)["Config"]["parameters"]["assignments"]["assignments"][0]["value"] = \
        "={{ $env.REFLEX }}"


def _break_r0(wf):
    _nodes(wf)["Result"]["type"] = "n8n-nodes-base.executeCommand"


def _break_r1(wf):
    del _nodes(wf)["Claim"]["parameters"]["options"]["redirect"]


def _break_r2(wf):
    del _nodes(wf)["Wazuh AR"]["onError"]


def _break_r4(wf):
    wf["connections"]["Claim 200"]["main"][1] = []


def _break_r5(wf):
    _nodes(wf)["Wazuh auth"]["parameters"]["options"]["allowUnauthorizedCerts"] = True


def _break_r6(wf):
    del _nodes(wf)["Verify dispatch"]["parameters"]["token"]


def _break_r7(wf):
    wf["settings"]["saveDataSuccessExecution"] = "all"


@pytest.mark.parametrize("breaker, expect", [
    (_break_f1, "$env"),
    (_break_r0, "not one of the 7.1 node types"),
    (_break_r1, "does not set follow redirects off explicitly"),
    (_break_r2, "'Wazuh AR' has no connected error output"),
    (_break_r4, "a path can end at 'Claim 200' (output 1)"),
    (_break_r5, "allowUnauthorizedCerts is not false"),
    (_break_r6, R6),
    (_break_r7, "settings differ from the 7.4 settings object"),
])
def test_one_broken_copy_of_the_committed_template_per_rule(tmp_path, breaker, expect):
    wf = _committed()
    breaker(wf)
    rc, _ = _run(tmp_path, {"reflex-p1-act.template.json": wf})
    assert rc == 1
    assert expect in _run.stdout, _run.stdout
