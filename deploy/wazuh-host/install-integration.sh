#!/bin/bash
# install-integration.sh — install custom-reflex on the Wazuh manager (spec 9.1, 9.3, 9.5, 9.6 steps 1-2).
# [REQ-WAZ-001, REQ-WAZ-002, REQ-WAZ-003, REQ-WAZ-004, REQ-WAZ-005, REQ-OPS-009]
#
# Operator-run, as root on the Wazuh host, in the quiet window of the WP-25 runbook entry and
# under its impact-ledger entry. It never restarts the manager and never edits the
# custom-n8n <integration> block: the block's bytes are hashed before and after
# and must equal the AT-009 baseline hash given with --n8n-block-sha256.
#
# Usage:
#   install-integration.sh --confirm-manager-change --n8n-block-sha256 <64 hex>
#                          --wazuh-uid <n> --wazuh-gid <n> --reflex-host <IPv4>
#                          --reflex-agent-name <name> [options]
#
#   --confirm-manager-change  required; without it nothing is read or written
#   --n8n-block-sha256 <hex>  custom_n8n_block_sha256 from the WP-02 AT-009 baseline file
#   --wazuh-uid/--wazuh-gid   numeric ids of wazuh in the manager container (check P-02.4);
#                             compared with `docker exec <container> id -u/-g wazuh`
#   --reflex-host <IPv4>      the Reflex host's mesh address; written into custom-reflex.py
#   --reflex-agent-name <n>   the Reflex host's Wazuh agent name; written into rule 101471
#   --source <dir>            repository checkout holding wazuh/ (default: this script's repo)
#   --render-key <path>       render-intake-key.sh (default /opt/reflex-ops/render-intake-key.sh)
#   --ops-dir <dir>           where wazuh-gid is written (default /opt/reflex-ops)
#   --container <name>        manager container (default single-node-wazuh.manager-1)
#   --etc-dir, --integrations-dir, --queue-dir, --logs-dir <host path>
#                             host sources of /var/ossec/{etc,integrations,queue,logs}
#                             (defaults: /var/lib/docker/volumes/single-node_wazuh_<name>/_data, P-02.1)
#   --manager-conf <host path> host source of the manager config holding custom-n8n
#                             (default /root/wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf)
#
# Every host path is checked against `docker inspect` of the container before
# anything is written, so files land on the persistent mounts and never in the
# container's writable layer (REQ-WAZ-003). Steps, in order:
#   1. backups <file>.bak-reflex-<UTC timestamp> of the manager config and of
#      reflex_decoders.xml / reflex_rules.xml when present (9.6 step 1);
#   2. <ops-dir>/wazuh-gid (root:root 0640), then render-intake-key.sh writes
#      etc/reflex/intake.key (9.5); a render failure stops before any manager file changes;
#   3. integrations/custom-reflex{,.py} root:<gid> 0750 (9.1);
#   4. queue/reflex/ <uid>:<gid> 0750 (9.3);
#   5. decoders/reflex_decoders.xml, rules/reflex_rules.xml <uid>:<gid> 0660 (1.9, 8.6);
#   6. the custom-reflex <integration> block inserted immediately after the
#      custom-n8n block, written in place (the config is a single-file bind
#      mount, so its inode must not change); skipped when already present.
# Then it prints the remaining 9.6 steps (validate, restart, verify), which the
# runbook runs. Re-running is safe: files are replaced, the block is not duplicated.
set -euo pipefail
umask 077

die() { echo "install-integration: $*" >&2; exit 1; }
usage() { sed -n '10,29p' "$0" >&2; exit 2; }

confirm=0
n8n_sha=""
wazuh_uid=""
wazuh_gid=""
reflex_host=""
reflex_agent=""
source_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
render_key=/opt/reflex-ops/render-intake-key.sh
ops_dir=/opt/reflex-ops
container=single-node-wazuh.manager-1
volumes=/var/lib/docker/volumes
etc_dir="$volumes/single-node_wazuh_etc/_data"
integrations_dir="$volumes/single-node_wazuh_integrations/_data"
queue_dir="$volumes/single-node_wazuh_queue/_data"
logs_dir="$volumes/single-node_wazuh_logs/_data"
manager_conf=/root/wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf

while [ "$#" -gt 0 ]; do
  case "$1" in
    --confirm-manager-change) confirm=1; shift ;;
    --n8n-block-sha256|--wazuh-uid|--wazuh-gid|--reflex-host|--reflex-agent-name|--source|--render-key|--ops-dir|--container|\
    --etc-dir|--integrations-dir|--queue-dir|--logs-dir|--manager-conf)
      [ "$#" -ge 2 ] || die "$1 needs a value"
      case "$1" in
        --n8n-block-sha256) n8n_sha="$2" ;;
        --wazuh-uid) wazuh_uid="$2" ;;
        --wazuh-gid) wazuh_gid="$2" ;;
        --reflex-host) reflex_host="$2" ;;
        --reflex-agent-name) reflex_agent="$2" ;;
        --source) source_dir="$2" ;;
        --render-key) render_key="$2" ;;
        --ops-dir) ops_dir="$2" ;;
        --container) container="$2" ;;
        --etc-dir) etc_dir="$2" ;;
        --integrations-dir) integrations_dir="$2" ;;
        --queue-dir) queue_dir="$2" ;;
        --logs-dir) logs_dir="$2" ;;
        --manager-conf) manager_conf="$2" ;;
      esac
      shift 2 ;;
    -h|--help) usage ;;
    *) echo "install-integration: unknown argument: $1" >&2; usage ;;
  esac
done

[ "$confirm" -eq 1 ] || die "refusing to run without --confirm-manager-change (runbook WP-25 entry and impact-ledger entry first)"
[ "$(id -u)" -eq 0 ] || die "must run as root"
[[ "$n8n_sha" =~ ^[0-9a-f]{64}$ ]] || die "--n8n-block-sha256 must be the 64-hex AT-009 baseline hash"
[[ "$wazuh_uid" =~ ^[0-9]{1,10}$ ]] || die "--wazuh-uid must be a decimal uid (check P-02.4)"
[[ "$wazuh_gid" =~ ^[0-9]{1,10}$ ]] || die "--wazuh-gid must be a decimal gid (check P-02.4)"
python3 -I -c 'import ipaddress, sys; ipaddress.IPv4Address(sys.argv[1])' "$reflex_host" 2>/dev/null \
  || die "--reflex-host must be the Reflex host's IPv4 mesh address"
[[ "$reflex_agent" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ ]] \
  || die "--reflex-agent-name must be the Reflex host's Wazuh agent name"
[[ "$container" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]] || die "--container is not a container name"

src_wrapper="$source_dir/wazuh/integrations/custom-reflex"
src_script="$source_dir/wazuh/integrations/custom-reflex.py"
src_block="$source_dir/wazuh/manager/integration-custom-reflex.xml"
src_decoders="$source_dir/wazuh/decoders/reflex_decoders.xml"
src_rules="$source_dir/wazuh/rules/reflex_rules.xml"
for f in "$src_wrapper" "$src_script" "$src_block" "$src_decoders" "$src_rules"; do
  { [ -f "$f" ] && [ -r "$f" ]; } || die "source file missing: $f"
done
# The shipped files carry placeholders: URL_HOST = "REFLEX_INTAKE_HOST" in custom-reflex.py
# and the agent name reflex.example.com in rule 101471. Each is replaced exactly once with
# --reflex-host / --reflex-agent-name before anything on the host changes.
render_dir="$(mktemp -d)"
trap 'rm -rf -- "$render_dir"' EXIT
python3 -I - "$src_script" "$src_rules" "$render_dir" "$reflex_host" "$reflex_agent" <<'PY' \
  || die "a shipped placeholder is missing; nothing written"
import re, sys
script, rules, out, host, agent = sys.argv[1:6]
pcre = agent.replace(".", "\\.").encode("ascii")
for src, name, old, new in (
        (script, "custom-reflex.py", b'URL_HOST = "REFLEX_INTAKE_HOST"\n',
         b'URL_HOST = "' + host.encode("ascii") + b'"\n'),
        (rules, "reflex_rules.xml", rb"^\(reflex\.example\.com\) ", rb"^\(" + pcre + rb"\) ")):
    text = open(src, "rb").read()
    if text.count(old) != 1:
        sys.exit(f"install-integration: {name}: placeholder not found exactly once")
    open(f"{out}/{name}", "wb").write(text.replace(old, new))
PY
[ -x "$render_key" ] || die "render-intake-key.sh not found or not executable: $render_key"
for d in "$etc_dir" "$integrations_dir" "$queue_dir" "$logs_dir" "$etc_dir/decoders" "$etc_dir/rules"; do
  [ -d "$d" ] || die "host directory missing: $d"
done
[ -f "$manager_conf" ] || die "manager config missing: $manager_conf"

# ---- live facts: wazuh ids (P-02.4) and mounts (P-02.1)
live_uid="$(docker exec "$container" id -u wazuh)" || die "docker exec $container id -u wazuh failed"
live_gid="$(docker exec "$container" id -g wazuh)" || die "docker exec $container id -g wazuh failed"
[ "$live_uid" = "$wazuh_uid" ] || die "wazuh uid in $container is $live_uid, not $wazuh_uid"
[ "$live_gid" = "$wazuh_gid" ] || die "wazuh gid in $container is $live_gid, not $wazuh_gid"
mounts="$(docker inspect --format '{{json .Mounts}}' "$container")" || die "docker inspect $container failed"
printf '%s' "$mounts" | python3 -I -c '
import json, os, sys
mounts = json.loads(sys.stdin.read())
want = dict(zip(sys.argv[1::2], sys.argv[2::2]))
have = {m.get("Destination"): m.get("Source") for m in mounts}
bad = 0
for dest, src in want.items():
    got = have.get(dest)
    if got is None or os.path.realpath(got) != os.path.realpath(src):
        print(f"install-integration: {dest} is mounted from {got!r}, expected {src!r}", file=sys.stderr)
        bad = 1
sys.exit(bad)
' /var/ossec/etc "$etc_dir" /var/ossec/integrations "$integrations_dir" \
  /var/ossec/queue "$queue_dir" /var/ossec/logs "$logs_dir" \
  /wazuh-config-mount/etc/ossec.conf "$manager_conf" \
  || die "a host path is not the persistent mount the container uses; nothing written"

# ---- the custom-n8n block must match the AT-009 baseline before anything changes
block_tool() {  # block_tool <check|insert> : the one program that reads or edits the manager config
  python3 -I - "$1" "$manager_conf" "$n8n_sha" "$src_block" <<'PY'
import hashlib, os, sys
import xml.etree.ElementTree as ET

mode, conf, want_sha, block_file = sys.argv[1:5]

def blocks(lines):
    """(first, last) line indexes of every <integration> block; same rule as at009-n8n-untouched.sh."""
    found, start = [], None
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith(b"<integration>"):
            start = i
        if start is not None and b"</integration>" in s:
            found.append((start, i))
            start = None
    return found

def named(lines, name):
    tag = b"<name>" + name + b"</name>"
    return [(a, b) for a, b in blocks(lines) if tag in b"".join(lines[a:b + 1])]

def n8n_block(lines):
    hits = named(lines, b"custom-n8n")
    if len(hits) != 1:
        sys.exit(f"install-integration: expected exactly one custom-n8n block, found {len(hits)}")
    a, b = hits[0]
    return a, b, b"".join(lines[a:b + 1])

def well_formed(data):
    """Parse check of the root-owned config; a DTD (entity expansion) is never parsed."""
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        return False
    body = data.split(b"?>", 1)[1] if data.lstrip().startswith(b"<?xml") else data
    try:
        ET.fromstring(b"<reflex-check>" + body + b"</reflex-check>")
        return True
    except ET.ParseError:
        return False

def normalise(chunk):
    return [l.strip() for l in chunk.splitlines() if l.strip()]

data = open(conf, "rb").read()
lines = data.splitlines(keepends=True)
a, b, n8n = n8n_block(lines)
if hashlib.sha256(n8n).hexdigest() != want_sha:
    sys.exit("install-integration: custom-n8n block SHA-256 differs from the AT-009 baseline; nothing written")
template = open(block_file, "rb").read()
existing = named(lines, b"custom-reflex")
if len(existing) > 1:
    sys.exit("install-integration: more than one custom-reflex block present; fix by hand from the backup")
if existing:
    ea, eb = existing[0]
    if normalise(b"".join(lines[ea:eb + 1])) != normalise(template):
        sys.exit("install-integration: a custom-reflex block is present but differs from "
                 "wazuh/manager/integration-custom-reflex.xml; fix by hand from the backup")
    print(f"install-integration: custom-reflex block already present (lines {ea + 1}-{eb + 1}); config unchanged")
    sys.exit(0)
if mode == "check":
    print(f"install-integration: custom-n8n block lines {a + 1}-{b + 1} match the AT-009 baseline")
    sys.exit(0)

first = lines[a]
indent = first[:len(first) - len(first.lstrip())]
eol = b"\r\n" if lines[b].endswith(b"\r\n") else b"\n"
insert = [indent + l + eol for l in template.splitlines() if l.strip()]
if not lines[b].endswith((b"\n", b"\r")):
    lines[b] += eol
new_lines = lines[:b + 1] + insert + lines[b + 1:]
new = b"".join(new_lines)

# Independent re-checks of the result before it touches the file.
na, nb, n8n_after = n8n_block(new_lines)
assert n8n_after == n8n, "custom-n8n block bytes changed"
assert (na, nb) == (a, b), "custom-n8n block moved"
assert len(named(new_lines, b"custom-reflex")) == 1, "custom-reflex block not inserted once"
assert new_lines[:b + 1] + new_lines[b + 1 + len(insert):] == lines, "unexpected change"
if well_formed(data) and not well_formed(new):
    sys.exit("install-integration: the result is not well-formed XML; nothing written")

# In place: the file is a single-file bind mount into the container, so the
# inode must stay the same (a rename would leave the container on the old file).
with open(conf, "r+b") as handle:
    handle.seek(0)
    handle.write(new)
    handle.truncate()
    handle.flush()
    os.fsync(handle.fileno())
check = open(conf, "rb").read()
if check != new:
    sys.exit("install-integration: read-back differs after write; restore from the backup")
print(f"install-integration: inserted the custom-reflex block after custom-n8n (lines {b + 2}-{b + 1 + len(insert)})")
PY
}
block_tool check

# ---- 1. backups (9.6 step 1)
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
backup() { cp -p -- "$1" "$1.bak-reflex-$stamp"; echo "install-integration: backup $1.bak-reflex-$stamp"; }
backup "$manager_conf"
for f in "$etc_dir/decoders/reflex_decoders.xml" "$etc_dir/rules/reflex_rules.xml"; do
  if [ -f "$f" ]; then backup "$f"; fi
done

# ---- 2. wazuh-gid and the intake key file (9.5)
install -d -o root -g root -m 0750 "$ops_dir"
printf '%s\n' "$wazuh_gid" > "$ops_dir/wazuh-gid.new"
chown root:root "$ops_dir/wazuh-gid.new"
chmod 0640 "$ops_dir/wazuh-gid.new"
mv -f "$ops_dir/wazuh-gid.new" "$ops_dir/wazuh-gid"
"$render_key" "$etc_dir/reflex" || die "render-intake-key.sh failed; integration files and manager config not changed"

# ---- 3. integration wrapper and script (9.1); replaced atomically
put() {  # put <src> <dest> <owner> <group> <mode>
  install -o "$3" -g "$4" -m "$5" "$1" "$2.reflex-new"
  mv -f "$2.reflex-new" "$2"
  echo "install-integration: installed $2 ($3:$4 $5)"
}
put "$render_dir/custom-reflex.py" "$integrations_dir/custom-reflex.py" root "$wazuh_gid" 0750
put "$src_wrapper" "$integrations_dir/custom-reflex" root "$wazuh_gid" 0750

# ---- 4. queue directory (9.3)
install -d -o "$wazuh_uid" -g "$wazuh_gid" -m 0750 "$queue_dir/reflex"
echo "install-integration: queue directory $queue_dir/reflex ($wazuh_uid:$wazuh_gid 0750)"

# ---- 5. decoder and rule files (8.6, 1.9)
put "$src_decoders" "$etc_dir/decoders/reflex_decoders.xml" "$wazuh_uid" "$wazuh_gid" 0660
put "$render_dir/reflex_rules.xml" "$etc_dir/rules/reflex_rules.xml" "$wazuh_uid" "$wazuh_gid" 0660

# ---- 6. the <integration> block (9.6), custom-n8n untouched
block_tool insert

cat <<EOF
install-integration: files installed; the manager has NOT been restarted.
Remaining 9.6 steps (runbook WP-25 entry):
  3. validate: scripts/wazuh-host/logtest-assert.py wazuh/logtest/cases-101470.json, and the manager
     configuration check recorded with P-02.1, inside $container
  4. restart the manager once (command recorded with P-02.1); then AT-006: a level >= 10 alert gives
     both 'sent to n8n: 200' and 'custom-reflex: alert <id> sent to reflex: 202' in integrations.log
  5. restore if custom-n8n stops showing 200: copy the *.bak-reflex-$stamp files over the
     originals and restart the manager
EOF
