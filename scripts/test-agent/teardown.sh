#!/usr/bin/env bash
# teardown.sh: stop and remove the Reflex test agent (spec 7.5, 7.7, 8.2; REQ-CISO-035, AT-059).
# Run by the operator from a workstation under a runbook entry. It reaches the Wazuh manager host
# (REFLEX_WAZUH_SSH) and the test-agent host (REFLEX_AGENT_SSH) only over `ssh -p REFLEX_SSH_PORT`.
#
#   scripts/test-agent/teardown.sh
#
# The agent ID is the one the Wazuh host lists for the name reflex-test-01. The script refuses (exit 1),
# changing nothing, while that ID is still pinned anywhere a pin lives:
#   - wazuh/rbac/policy.json, n8n/workflows/config.json, the site reflex.env (pins.py check-unpinned);
#   - the deployed /opt/reflex/reflex.env on the test-agent host (REFLEX_TEST_AGENT_ID=<id>).
# A protected agent ID (000 and REFLEX_PROTECTED_AGENT_IDS) exits 3, changing nothing.
# Then: the agent host `docker compose down` in /opt/reflex-test-agent, `shred -u` the client.keys file, and
# the Wazuh host `manage_agents -r <id>`. With no agent of that name on the Wazuh host it still stops the container.
#
# Exit 0 done, 1 refused or failed, 3 production agent ID, 64 usage.
set -euo pipefail

ROOT="${REFLEX_REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
SITE_ENV=${REFLEX_SITE_ENV:-/etc/reflex/site.env}
site() {  # site <KEY>: the value from the environment, else the last KEY= line of $SITE_ENV
  local v=${!1:-}
  if [ -z "$v" ] && [ -r "$SITE_ENV" ]; then v=$(sed -n "s/^$1=//p" "$SITE_ENV" | tail -n 1); fi
  [ -n "$v" ] || { echo "$(basename "$0"): $1 is not set (environment or $SITE_ENV)" >&2; exit 1; }
  printf '%s' "$v"
}
SSH_PORT=$(site REFLEX_SSH_PORT)
WAZUH_SSH=$(site REFLEX_WAZUH_SSH)     # ssh destination of the Wazuh manager host
AGENT_SSH=$(site REFLEX_AGENT_SSH)     # ssh destination of the host that runs the test agent
MANAGER="${REFLEX_MANAGER_CONTAINER:-single-node-wazuh.manager-1}"
AGENT_NAME=reflex-test-01
INSTALL_DIR=/opt/reflex-test-agent
DEPLOYED_ENV=/opt/reflex/reflex.env

die() { echo "teardown.sh: $1" >&2; exit "${2:-1}"; }
say() { echo "teardown.sh: $*" >&2; }
remote() { local host=$1; shift; ssh -q -p "$SSH_PORT" -o BatchMode=yes -o ConnectTimeout=20 "$host" "$@"; }
mgr() { remote "$WAZUH_SSH" "docker exec $MANAGER /var/ossec/bin/$*"; }

[ $# -eq 0 ] || die "usage: scripts/test-agent/teardown.sh (no arguments)" 64

LIST="$(mgr manage_agents -l)" || die "cannot list agents on $WAZUH_SSH"
IDS=()
while IFS= read -r id; do [ -n "$id" ] && IDS+=("$id"); done \
  < <(sed -n "s/^[[:space:]]*ID: \([0-9]\{3,5\}\), Name: ${AGENT_NAME}, .*/\1/p" <<<"$LIST")
[ "${#IDS[@]}" -le 1 ] || die "$WAZUH_SSH lists ${#IDS[@]} agents named $AGENT_NAME (${IDS[*]}); resolve by hand"
AGENT_ID="${IDS[0]:-}"

if [ -n "$AGENT_ID" ]; then
  python3 -I "$ROOT/scripts/test-agent/pins.py" check-id "$AGENT_ID" 2>/dev/null \
    || die "agent $AGENT_ID is a protected production agent; refusing" 3
  python3 -I "$ROOT/scripts/test-agent/pins.py" check-unpinned "$AGENT_ID" \
    || die "agent $AGENT_ID is still pinned in the repository; unpin it under change control first"
  rc=0
  remote "$AGENT_SSH" "grep -qx 'REFLEX_TEST_AGENT_ID=$AGENT_ID' $DEPLOYED_ENV" || rc=$?
  case "$rc" in
    0) die "agent $AGENT_ID is still pinned in $AGENT_SSH $DEPLOYED_ENV; redeploy the unpinned reflex.env first" ;;
    1) ;;                                            # grep: no such line, so not pinned
    *) die "cannot read $AGENT_SSH $DEPLOYED_ENV (exit $rc); refusing, fail closed" ;;
  esac
else
  say "$WAZUH_SSH lists no agent named $AGENT_NAME; stopping the container only"
fi

remote "$AGENT_SSH" "if [ -f $INSTALL_DIR/compose.yaml ]; then cd $INSTALL_DIR && docker compose down; fi" >/dev/null \
  || die "docker compose down failed on $AGENT_SSH"
remote "$AGENT_SSH" "if [ -f $INSTALL_DIR/client.keys ]; then shred -u $INSTALL_DIR/client.keys; fi" \
  || die "cannot shred client.keys on $AGENT_SSH"
say "$AGENT_SSH: container stopped, client.keys shredded"

if [ -n "$AGENT_ID" ]; then
  OUT="$(mgr manage_agents -r "$AGENT_ID")" || die "manage_agents -r $AGENT_ID failed on $WAZUH_SSH"
  grep -q "Agent '$AGENT_ID' removed" <<<"$OUT" || die "$WAZUH_SSH did not confirm removal of agent $AGENT_ID"
  say "$WAZUH_SSH: agent $AGENT_ID removed"
fi
