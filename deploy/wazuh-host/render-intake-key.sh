#!/bin/bash
# render-intake-key.sh <host path of /var/ossec/etc/reflex recorded by P-02.1>  — REQ-WAZ-004
#
# Spec 9.5 [REQ-WAZ-004, REQ-CISO-024, REQ-SEC-008, REQ-SEC-015]. Installed as
# /opt/reflex-ops/render-intake-key.sh and run as root on the Wazuh manager host.
# Fetches the intake ring REFLEX_INTAKE_HMAC_KEY from the self-hosted vault folder
# REFLEX_VAULT_INTAKE_PATH with the manager deploy identity
# REFLEX_VAULT_MANAGER_IDENTITY (both from the site file, deploy/site.env.example)
# and writes only its active entry to <dir>/intake.key
# (root:<wazuh gid> 0640, directory 0750): two ASCII lines, kid=k<n> and key=...
# The key never reaches argv, a log or stdout; only the kid line is printed.
# Any failure aborts before the existing key file is touched.
set -euo pipefail
umask 077
DEST_DIR=${1:?usage: render-intake-key.sh <host path of /var/ossec/etc/reflex>}
SITE_ENV=${REFLEX_SITE_ENV:-/etc/reflex/site.env}
site() {  # site <KEY>: the value from the environment, else the last KEY= line of $SITE_ENV
  local v=${!1:-}
  if [ -z "$v" ] && [ -r "$SITE_ENV" ]; then v=$(sed -n "s/^$1=//p" "$SITE_ENV" | tail -n 1); fi
  [ -n "$v" ] || { echo "render-intake-key: $1 is not set (environment or $SITE_ENV)" >&2; exit 1; }
  printf '%s' "$v"
}
IDENTITY=$(site REFLEX_VAULT_MANAGER_IDENTITY)
INTAKE_PATH=$(site REFLEX_VAULT_INTAKE_PATH)
[[ "$IDENTITY" =~ ^[A-Za-z0-9._-]{1,64}$ ]] \
  || { echo "render-intake-key: REFLEX_VAULT_MANAGER_IDENTITY is not a plain name" >&2; exit 1; }
[[ "$INTAKE_PATH" =~ ^(/[A-Za-z0-9._-]+)+$ ]] \
  || { echo "render-intake-key: REFLEX_VAULT_INTAKE_PATH is not a vault folder path" >&2; exit 1; }
GID_FILE=/opt/reflex-ops/wazuh-gid                         # written by install-integration.sh (P-02.4)
{ [ -f "$GID_FILE" ] && [ -r "$GID_FILE" ]; } \
  || { echo "render-intake-key: $GID_FILE missing or unreadable" >&2; exit 1; }
WAZUH_GID=$(cat "$GID_FILE")                               # numeric gid of wazuh in the manager container (P-02.4)
[[ "$WAZUH_GID" =~ ^[0-9]{1,10}$ ]] \
  || { echo "render-intake-key: $GID_FILE does not hold a decimal gid" >&2; exit 1; }
WORK=$(mktemp -d /dev/shm/reflex-intake.XXXXXX)
trap 'find "$WORK" -type f -exec shred -u {} + 2>/dev/null || true; rm -rf "$WORK"' EXIT
# shellcheck source=/dev/null  # installed beside this script from deploy/common/infisical-access.sh (11.1)
. /opt/reflex-ops/infisical-access.sh                     # section 11.1 access block: infisical_login, infisical_get
infisical_login "/etc/reflex/infisical/$IDENTITY.env"   # manager deploy identity only; self-hosted vault only
infisical_get REFLEX_INTAKE_HMAC_KEY "$INTAKE_PATH" "$WORK/ring"   # any failure aborts; the key file is left unchanged
unset INFISICAL_TOKEN
python3 -I - "$WORK/ring" "$WORK/intake.key" <<'PY'
import re, sys
ring = open(sys.argv[1], encoding="ascii").read().strip()
m = re.fullmatch(r"v1;active=(k[0-9]{1,4})((?:;k[0-9]{1,4}=[A-Za-z0-9_-]{43,86}){1,4})", ring)
if not m: sys.exit("render-intake-key: ring malformed")
entries = dict(e.split("=", 1) for e in m.group(2).lstrip(";").split(";"))
kid = m.group(1)
if kid not in entries: sys.exit("render-intake-key: active kid not in ring")
open(sys.argv[2], "w", encoding="ascii").write(f"kid={kid}\nkey={entries[kid]}\n")
PY
install -d -o root -g "$WAZUH_GID" -m 0750 "$DEST_DIR"
install -o root -g "$WAZUH_GID" -m 0640 "$WORK/intake.key" "$DEST_DIR/intake.key.new"
mv -f "$DEST_DIR/intake.key.new" "$DEST_DIR/intake.key"
echo "render-intake-key: wrote $DEST_DIR/intake.key (kid only shown): $(head -1 "$DEST_DIR/intake.key")"
