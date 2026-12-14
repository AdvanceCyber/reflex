#!/usr/bin/env bash
# setup.sh: build, enrol and start the Reflex test agent (spec 1.4, 2.4, 8.1, 8.2; REQ-TEST-001,
# REQ-TEST-005, REQ-CISO-035). Run by the operator from a workstation, from a clean checkout, under
# the runbook entry of WP-24 or the WP-26 teardown/setup cycle (AT-059). It reaches the Wazuh
# manager host (REFLEX_WAZUH_SSH) and the test-agent host (REFLEX_AGENT_SSH) only over
# `ssh -p REFLEX_SSH_PORT`; all three come from the site file (deploy/site.env.example).
#
#   scripts/test-agent/setup.sh
#
# Steps, each stopping the script on failure:
#   1. Refuse unless the three repository pins are unpinned (scripts/test-agent/pins.py check-clear)
#      and the work tree is clean (the image is built from `git archive HEAD`).
#   2. Refuse if the Wazuh host already lists an agent named reflex-test-01 (run teardown.sh first).
#   3. the agent host: build reflex-test-agent:4.14.11-<sha12> from `git archive HEAD` with
#      --build-arg PYTHON3_PIN=<deploy/test-agent/python3.pin>; record the image ID in
#      /opt/reflex-test-agent/image-id; install compose.yaml and .env (REFLEX_TEST_AGENT_IMAGE).
#   4. the Wazuh host: `manage_agents -a any -n reflex-test-01`, read "Agent added with ID <id>." (P-01.1);
#      refuse a production ID (exit 3) and remove the new agent again; create group reflex-test if
#      absent and assign it (`agent_groups -a -i <id> -g reflex-test -q -f`).
#   5. Key: `manage_agents -j -e <id>` on the Wazuh host, base64-decoded on the workstation, written over ssh stdin to
#      the agent host /opt/reflex-test-agent/client.keys as root:999 0640. The key is never printed or logged.
#   6. the agent host: `docker compose up -d`; the Wazuh host: wait up to REFLEX_AGENT_WAIT_S (default 180) seconds for
#      `agent_control -l` to show the agent Active.
#   7. Pin the new ID in wazuh/rbac/policy.json, n8n/workflows/config.json and the site reflex.env
#      (pins.py pin) and print the change-control steps that follow (commit, RBAC policy PUT,
#      re-provisioning, deploy) and the P-03.3 resolver check.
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
GROUP=reflex-test
INSTALL_DIR=/opt/reflex-test-agent
WAZUH_GID=999                                        # wazuh group in the agent image (P-01.1)
WAIT_S="${REFLEX_AGENT_WAIT_S:-180}"

die() { echo "setup.sh: $1" >&2; exit "${2:-1}"; }
say() { echo "setup.sh: $*" >&2; }
remote() { local host=$1; shift; ssh -q -p "$SSH_PORT" -o BatchMode=yes -o ConnectTimeout=20 "$host" "$@"; }
mgr() { remote "$WAZUH_SSH" "docker exec $MANAGER /var/ossec/bin/$*"; }

[ $# -eq 0 ] || die "usage: scripts/test-agent/setup.sh (no arguments)" 64
[[ "$WAIT_S" =~ ^[0-9]+$ ]] || die "REFLEX_AGENT_WAIT_S must be a number of seconds" 64

# 1. local preconditions
python3 -I "$ROOT/scripts/test-agent/pins.py" check-clear \
  || die "the repository still pins a test agent; unpin it under change control and run teardown.sh first"
[ -z "$(git -C "$ROOT" status --porcelain)" ] || die "work tree is not clean; commit or remove changes first"
PIN="$(tr -d '[:space:]' < "$ROOT/deploy/test-agent/python3.pin")"
[[ "$PIN" =~ ^[0-9][0-9A-Za-z._+-]*-[0-9A-Za-z._+]+$ ]] || die "deploy/test-agent/python3.pin is not <version>-<release>"
SHA="$(git -C "$ROOT" rev-parse HEAD)"
TAG="reflex-test-agent:4.14.11-${SHA:0:12}"

# 2. no existing enrolment
LIST="$(mgr manage_agents -l)" || die "cannot list agents on $WAZUH_SSH"
if grep -q "Name: ${AGENT_NAME}," <<<"$LIST"; then
  die "$WAZUH_SSH already lists an agent named $AGENT_NAME; run scripts/test-agent/teardown.sh first"
fi

# 3. build on the agent host
say "building $TAG on $AGENT_SSH from git archive $SHA"
git -C "$ROOT" archive --format=tar HEAD \
  | remote "$AGENT_SSH" "docker build -q -f deploy/test-agent/Dockerfile --build-arg PYTHON3_PIN=$PIN -t $TAG -" >/dev/null \
  || die "image build on $AGENT_SSH failed"
IMAGE_ID="$(remote "$AGENT_SSH" "docker image inspect -f '{{.Id}}' $TAG")" || die "cannot read the image ID on $AGENT_SSH"
[[ "$IMAGE_ID" =~ ^sha256:[0-9a-f]{64}$ ]] || die "unexpected image ID from $AGENT_SSH"
git -C "$ROOT" show "HEAD:deploy/test-agent/compose.yaml" \
  | remote "$AGENT_SSH" "install -d -m 0750 $INSTALL_DIR && cat > $INSTALL_DIR/compose.yaml.new && mv $INSTALL_DIR/compose.yaml.new $INSTALL_DIR/compose.yaml && chmod 0640 $INSTALL_DIR/compose.yaml" \
  || die "cannot install compose.yaml on $AGENT_SSH"
printf 'REFLEX_TEST_AGENT_IMAGE=%s\n' "$TAG" \
  | remote "$AGENT_SSH" "cat > $INSTALL_DIR/.env && chmod 0640 $INSTALL_DIR/.env" || die "cannot write the compose .env on $AGENT_SSH"
printf '%s %s\n' "$IMAGE_ID" "$TAG" \
  | remote "$AGENT_SSH" "cat > $INSTALL_DIR/image-id && chmod 0640 $INSTALL_DIR/image-id" || die "cannot record the image ID on $AGENT_SSH"
say "image $TAG id $IMAGE_ID"

# 4. enrol on the Wazuh host
ADD="$(mgr manage_agents -a any -n "$AGENT_NAME")" || die "manage_agents -a failed on $WAZUH_SSH"
AGENT_ID="$(sed -n 's/.*Agent added with ID \([0-9]\{3,5\}\)\..*/\1/p' <<<"$ADD" | head -n 1)"
[ -n "$AGENT_ID" ] || die "manage_agents -a did not report an agent ID"
if ! python3 -I "$ROOT/scripts/test-agent/pins.py" check-id "$AGENT_ID" 2>/dev/null; then
  mgr manage_agents -r "$AGENT_ID" >/dev/null || true
  die "manager assigned production agent ID $AGENT_ID; removed it again, nothing else changed" 3
fi
say "enrolled $AGENT_NAME as agent $AGENT_ID"
GROUPS_OUT="$(mgr agent_groups -l)" || die "agent_groups -l failed on $WAZUH_SSH"
if ! grep -Eq "^[[:space:]]*${GROUP} \(" <<<"$GROUPS_OUT"; then
  mgr agent_groups -a -g "$GROUP" -q >/dev/null || die "cannot create group $GROUP on $WAZUH_SSH"
fi
mgr agent_groups -a -i "$AGENT_ID" -g "$GROUP" -q -f >/dev/null || die "cannot assign agent $AGENT_ID to $GROUP"

# 5. key import, never shown
mgr manage_agents -j -e "$AGENT_ID" \
  | python3 -I -c 'import base64,json,sys
d=json.load(sys.stdin)
if d.get("error"): sys.exit(1)
line=base64.b64decode(d["data"]).decode().strip()
if len(line.split())!=4: sys.exit(1)
sys.stdout.write(line+"\n")' \
  | remote "$AGENT_SSH" "umask 077 && cat > $INSTALL_DIR/client.keys.new && chown 0:$WAZUH_GID $INSTALL_DIR/client.keys.new && chmod 0640 $INSTALL_DIR/client.keys.new && mv $INSTALL_DIR/client.keys.new $INSTALL_DIR/client.keys" \
  || die "key import to $AGENT_SSH failed (key not shown)"
say "client.keys written on $AGENT_SSH as root:$WAZUH_GID 0640 (content not shown)"

# 6. start and wait for Active
remote "$AGENT_SSH" "cd $INSTALL_DIR && docker compose up -d" >/dev/null || die "docker compose up failed on $AGENT_SSH"
deadline=$(( $(date +%s) + WAIT_S ))
while :; do
  if mgr agent_control -l 2>/dev/null | grep -Eq "ID: ${AGENT_ID}, Name: ${AGENT_NAME}, .*Active"; then break; fi
  [ "$(date +%s)" -lt "$deadline" ] || die "agent $AGENT_ID not Active on $WAZUH_SSH after ${WAIT_S}s"
  sleep 5
done
say "agent $AGENT_ID Active on $WAZUH_SSH"

# 7. pins and next steps
python3 -I "$ROOT/scripts/test-agent/pins.py" pin "$AGENT_ID" >/dev/null || die "pinning $AGENT_ID failed"
cat >&2 <<EOF
setup.sh: pinned agent $AGENT_ID in wazuh/rbac/policy.json, n8n/workflows/config.json and the site reflex.env.
Next, under change control (spec 7.5, 7.7, 10.3):
  1. commit the two repository files;
  2. update the Wazuh RBAC policy reflex-n8n-ar-test-agent to agent:id:$AGENT_ID on $WAZUH_SSH with
     PUT /security/policies/{policy_id} (spec 7.5);
  3. re-provision the n8n workflows (scripts/wazuh-host/provision-n8n-reflex.sh) and redeploy Reflex;
  4. check P-03.3: docker exec reflex-test-agent cat /etc/resolv.conf on $AGENT_SSH (expected 127.0.0.11;
     any other global resolver goes into seeds/critical-infra.json).
EOF
echo "$AGENT_ID"
