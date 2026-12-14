#!/usr/bin/env bash
# reconcile-actions.sh: collect the test agent's firewall state, its reflex-fw log and the newest
# Wazuh host API-call export, then run `reflex reconcile-actions` on them (spec 12.6) [REQ-CISO-006].
#
# Run as root on the Reflex host at the Phase 2 gate and after every V test (13.4):
#
#   /opt/reflex/scripts/reconcile-actions.sh
#
# Inputs:
#   docker exec reflex-test-agent iptables -w -S REFLEX-DROP; ip6tables -w -S REFLEX-DROP6
#   docker exec reflex-test-agent cat /var/ossec/logs/active-responses.log  (only `reflex-fw:` lines kept)
#   the newest /opt/reflex/exchange/api-calls-*.jsonl (export-api-log.py output copied from the Wazuh host)
#   /opt/reflex/exchange/drills.jsonl when it exists (scripts/live/at086-engine-stop-drill.sh)
# Output: /opt/reflex/exchange/reconcile-<UTC ts>/{rules.txt,ar.log,api.jsonl[,drills.jsonl]}, then
#   docker compose -p reflex ... exec -T reflex-worker reflex reconcile-actions --dir /exchange/reconcile-<ts>
# whose JSON goes to stdout. The worker mounts /opt/reflex/exchange read-only at /exchange.
#
# Exit: the command's own status (0 clean, 1 cases named in its output, 65 unusable input); 1 when
# collection fails (missing container, missing API export); 64 on arguments.
set -euo pipefail

BASE="${REFLEX_BASE:-/opt/reflex}"
EXCHANGE="${REFLEX_EXCHANGE_DIR:-$BASE/exchange}"
AGENT_CONTAINER="${REFLEX_TEST_AGENT_CONTAINER:-reflex-test-agent}"
AR_LOG=/var/ossec/logs/active-responses.log

die() { echo "reconcile-actions.sh: $1" >&2; exit "${2:-1}"; }

[ $# -eq 0 ] || die "usage: reconcile-actions.sh (no arguments)" 64
[ -d "$EXCHANGE" ] || die "$EXCHANGE does not exist"

newest_api=""
while IFS= read -r f; do newest_api=$f; break; done < <(ls -1t "$EXCHANGE"/api-calls-*.jsonl 2>/dev/null || true)
[ -n "$newest_api" ] || die "no api-calls-*.jsonl export in $EXCHANGE; run export-api-log.py on the Wazuh host and copy it here"

ts="$(date -u +%Y%m%dT%H%M%SZ)"
name="reconcile-$ts"
n=0
until mkdir -m 0750 "$EXCHANGE/$name" 2>/dev/null; do     # two runs in one second get -1, -2, ...
  n=$((n + 1))
  [ "$n" -lt 100 ] || die "cannot create a fresh reconcile directory in $EXCHANGE"
  name="reconcile-$ts-$n"
done
ts="${name#reconcile-}"
dir="$EXCHANGE/$name"
umask 027

docker exec "$AGENT_CONTAINER" iptables -w -S REFLEX-DROP > "$dir/rules.txt" \
  || die "cannot list REFLEX-DROP in $AGENT_CONTAINER"
docker exec "$AGENT_CONTAINER" ip6tables -w -S REFLEX-DROP6 >> "$dir/rules.txt" \
  || die "cannot list REFLEX-DROP6 in $AGENT_CONTAINER"
docker exec "$AGENT_CONTAINER" cat "$AR_LOG" > "$dir/ar.full" || die "cannot read $AR_LOG in $AGENT_CONTAINER"
grep ' reflex-fw: ' "$dir/ar.full" > "$dir/ar.log" || true          # no reflex-fw line yet is valid
rm -f "$dir/ar.full"
cp "$newest_api" "$dir/api.jsonl"
if [ -f "$EXCHANGE/drills.jsonl" ]; then cp "$EXCHANGE/drills.jsonl" "$dir/drills.jsonl"; fi
chmod 0644 "$dir"/*                                    # the worker reads them as its own uid
chmod 0755 "$dir"

echo "reconcile-actions.sh: inputs in $dir (api export $(basename "$newest_api"))" >&2
rc=0
docker compose -p reflex -f "$BASE/compose.yaml" --env-file "$BASE/image.env" \
  exec -T reflex-worker reflex reconcile-actions --dir "/exchange/reconcile-$ts" || rc=$?
exit "$rc"
