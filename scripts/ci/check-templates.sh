#!/usr/bin/env bash
# Fail on any n8n workflow file that breaks the template rules (spec 7.1, 7.3.1, 7.4, 10.6)
# [REQ-N8N-001, REQ-N8N-004, REQ-N8N-005, REQ-N8N-008, REQ-N8N-010, REQ-DSP-004].
#
# Usage: scripts/ci/check-templates.sh [<dir>]   (default: n8n/workflows of this repository)
#
# Every *.json in <dir> (templates, exports, config.json):
#   F1  no `$env`, `process.env` or `crypto` string, and no Code node (also the legacy
#       Function and Function Item nodes) (7.1)
# Every workflow file (*.json with a "nodes" list: templates and the exports from the Wazuh host):
#   R0  only the 7.1 node types: Webhook, JWT, IF, Set, HTTP Request, Wait, Respond to Webhook
#   R5  TLS verification on (P-10, the operator 2026-12-13): no node sets "Ignore SSL Issues"
#       (allowUnauthorizedCerts); "Wazuh auth", "Wazuh AR" and "Wazuh logout" provide the
#       SSL-certificate credential (provideSslCertificates + httpSslAuth)
#   R7  the 7.4 settings object exactly, no errorWorkflow
# Every *.template.json additionally (7.3.1):
#   R1  every HTTP Request node writes follow-redirects off explicitly
#   R2  "Verify dispatch", "Sign claim", "Claim", "Wazuh auth", "Wazuh AR", "Wazuh logout"
#       (when present) and "Callback 1"-"Callback 3" continue on the error output
#       (onError "continueErrorOutput") and that output is connected
#   R4  no path from the Webhook node can end before a Respond to Webhook node: every
#       output a node can take before a Respond node (both IF outputs, both outputs of an
#       error-output node) is connected, and no node that can fail sits there without an
#       error output
#   R6  "Verify dispatch" carries its verify-input expression (spec 7.3)
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
dir="${1:-$root/n8n/workflows}"
[ -d "$dir" ] || { echo "check-templates: no such directory: $dir" >&2; exit 2; }

shopt -s nullglob
files=("$dir"/*.json)
if [ "${#files[@]}" -eq 0 ]; then
  echo "check-templates: no workflow files in $dir; nothing to check"
  exit 0
fi

fail=0
check() {
  local label="$1" pattern="$2"
  local hits
  if hits="$(grep -n -H -E -- "$pattern" "${files[@]}")"; then
    printf '%s\n' "$hits" | sed "s|^$dir/||; s|^|check-templates: $label: |"
    fail=1
  fi
}

# shellcheck disable=SC2016  # literal "$env" is the pattern, not an expansion
check '$env' '\$env'
check 'process.env' 'process\.env'
check 'crypto' 'crypto'
check 'Code node' '"type"[[:space:]]*:[[:space:]]*"n8n-nodes-base\.(code|function|functionItem)"'

if ! python3 -I - "${files[@]}" <<'PY'
import json
import pathlib
import sys

ALLOWED = {
    "n8n-nodes-base.webhook", "n8n-nodes-base.jwt", "n8n-nodes-base.if", "n8n-nodes-base.set",
    "n8n-nodes-base.httpRequest", "n8n-nodes-base.wait", "n8n-nodes-base.respondToWebhook",
}
SETTINGS = {
    "executionOrder": "v1", "saveDataSuccessExecution": "none", "saveDataErrorExecution": "none",
    "saveManualExecutions": False, "saveExecutionProgress": False, "executionTimeout": 120,
    "timezone": "UTC", "callerPolicy": "workflowsFromSameOwner",
}
ERROR_OUTPUT = ["Verify dispatch", "Sign claim", "Claim", "Wazuh auth", "Wazuh AR",
                "Callback 1", "Callback 2", "Callback 3"]
OPTIONAL_ERROR_OUTPUT = ["Wazuh logout"]
WAZUH_NODES = ["Wazuh auth", "Wazuh AR", "Wazuh logout"]
CAN_FAIL = {"n8n-nodes-base.jwt", "n8n-nodes-base.httpRequest", "n8n-nodes-base.wait"}
problems = []


def bad(path, msg):
    problems.append(f"check-templates: {path.name}: {msg}")


def outputs(conns, name):
    return (conns.get(name) or {}).get("main") or []


def connected(conns, name, index):
    outs = outputs(conns, name)
    return index < len(outs) and bool(outs[index])


def walk_unsafe(obj, path, trail=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "allowUnauthorizedCerts" and v is not False:
                bad(path, f"{trail}: allowUnauthorizedCerts is not false (TLS verification must stay on)")
            walk_unsafe(v, path, f"{trail}.{k}" if trail else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            walk_unsafe(v, path, f"{trail}[{i}]")


for arg in sys.argv[1:]:
    path = pathlib.Path(arg)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        bad(path, f"not valid JSON ({exc.__class__.__name__})")
        continue
    if not isinstance(data, dict) or not isinstance(data.get("nodes"), list):
        continue  # config.json and other non-workflow files: F1 only
    nodes = {n.get("name"): n for n in data["nodes"] if isinstance(n, dict)}
    conns = data.get("connections") or {}
    template = path.name.endswith(".template.json")

    # R0
    for name, n in nodes.items():
        if n.get("type") not in ALLOWED:
            bad(path, f"node {name!r} has type {n.get('type')!r}, not one of the 7.1 node types")
    # R5
    walk_unsafe(data, path)
    for name in WAZUH_NODES:
        n = nodes.get(name)
        if n is None:
            if name != "Wazuh logout":
                bad(path, f"node {name!r} missing")
            continue
        if (n.get("parameters") or {}).get("provideSslCertificates") is not True \
                or "httpSslAuth" not in (n.get("credentials") or {}):
            bad(path, f"node {name!r} does not verify TLS through the httpSslAuth credential")
    # R7
    settings = data.get("settings")
    if settings != SETTINGS:
        bad(path, "settings differ from the 7.4 settings object")
    if isinstance(settings, dict) and "errorWorkflow" in settings:
        bad(path, "settings set an errorWorkflow")
    if not template:
        continue

    # R1
    for name, n in nodes.items():
        if n.get("type") != "n8n-nodes-base.httpRequest":
            continue
        follow = (((n.get("parameters") or {}).get("options") or {}).get("redirect") or {}) \
            .get("redirect", {}).get("followRedirects", None)
        if follow is not False:
            bad(path, f"HTTP Request node {name!r} does not set follow redirects off explicitly")
    # R2
    for name in ERROR_OUTPUT + OPTIONAL_ERROR_OUTPUT:
        n = nodes.get(name)
        if n is None:
            if name not in OPTIONAL_ERROR_OUTPUT:
                bad(path, f"node {name!r} missing")
            continue
        if n.get("onError") != "continueErrorOutput" or not connected(conns, name, 1):
            bad(path, f"node {name!r} has no connected error output (onError continueErrorOutput)")
    # R6
    verify = nodes.get("Verify dispatch")
    if verify is not None:
        expr = (verify.get("parameters") or {}).get("token")
        if not isinstance(expr, str) or not expr.startswith("={{") or "authorization" not in expr:
            bad(path, "node 'Verify dispatch' lacks its verify-input expression (spec 7.3)")
    # R4
    hooks = [name for name, n in nodes.items() if n.get("type") == "n8n-nodes-base.webhook"]
    if len(hooks) != 1:
        bad(path, f"expected exactly one Webhook node, found {len(hooks)}")
    seen, queue = set(), list(hooks)
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        seen.add(name)
        n = nodes.get(name)
        if n is None:
            bad(path, f"connection to unknown node {name!r}")
            continue
        if n.get("type") == "n8n-nodes-base.respondToWebhook":
            continue  # this path has answered the caller
        if n.get("type") == "n8n-nodes-base.if" or n.get("onError") == "continueErrorOutput":
            required = [0, 1]
        else:
            required = [0]
            if n.get("type") in CAN_FAIL:
                bad(path, f"node {name!r} can fail before a Respond node and has no error output")
        for i in required:
            if not connected(conns, name, i):
                bad(path, f"a path can end at {name!r} (output {i}) before a Respond node")
        for out in outputs(conns, name):
            for edge in out or []:
                queue.append(edge.get("node"))

for p in problems:
    print(p)
sys.exit(1 if problems else 0)
PY
then
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "check-templates: FAILED"
  exit 1
fi
echo "check-templates: ${#files[@]} file(s) clean"
