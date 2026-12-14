#!/bin/bash
# provision-n8n-reflex.sh act|rollback|all  — REQ-N8N-008, REQ-CISO-025
#
# Spec 7.6 [REQ-N8N-008, REQ-CISO-024, REQ-CISO-025, REQ-OPS-009]. Installed as
# /opt/reflex-ops/provision-n8n-reflex.sh (root:root 0750) beside
# provision_n8n_reflex.py, infisical-access.sh and n8n/ (templates, config.json);
# run as root on the Wazuh host by the operator. Fetches the four 7.6 secrets and the Wazuh API CA
# certificate (P-10: TLS verified through the
# "Reflex Wazuh API CA" credential) with the n8n provisioning identity, takes the
# short-lived n8n API key the operator wrote to /dev/shm/reflex-n8n-api-key, and runs the
# Python helper. Everything secret lives only in a /dev/shm work directory that is
# shredded on exit. Never touches workflow ExampleWorkflow1, the n8n container or
# the Wazuh manager configuration.
set -euo pipefail
umask 077
MODE=${1:-all}
case "$MODE" in act|rollback|all) ;; *) echo "usage: $0 act|rollback|all" >&2; exit 64 ;; esac
WORK=$(mktemp -d /dev/shm/reflex-n8n.XXXXXX)
cleanup() {
  find "$WORK" -type f -exec shred -u {} + 2>/dev/null || true
  rm -rf "$WORK"
  if [ -e "$WORK" ]; then echo "provision: cleanup FAILED for $WORK" >&2; exit 70; fi
}
trap cleanup EXIT
# shellcheck source=/dev/null  # installed beside this script from deploy/common/infisical-access.sh (11.1)
. /opt/reflex-ops/infisical-access.sh                       # section 11.1 access block: infisical_login, infisical_get
SITE_ENV=${REFLEX_SITE_ENV:-/etc/reflex/site.env}
site() {  # site <KEY>: the value from the environment, else the last KEY= line of $SITE_ENV
  local v=${!1:-}
  if [ -z "$v" ] && [ -r "$SITE_ENV" ]; then v=$(sed -n "s/^$1=//p" "$SITE_ENV" | tail -n 1); fi
  [ -n "$v" ] || { echo "provision: $1 is not set (environment or $SITE_ENV)" >&2; exit 78; }
  printf '%s' "$v"
}
IDENTITY=$(site REFLEX_VAULT_N8N_IDENTITY)
ENGINE_PATH=$(site REFLEX_VAULT_ENGINE_PATH)
N8N_PATH=$(site REFLEX_VAULT_N8N_PATH)
infisical_login "/etc/reflex/infisical/$IDENTITY.env"   # n8n provisioning identity only; self-hosted vault only
for pair in "REFLEX_DISPATCH_JWT_KEY:$ENGINE_PATH" "REFLEX_ENGINE_JWT_KEY:$ENGINE_PATH" \
            "WAZUH_API_REFLEX_USER:$N8N_PATH" "WAZUH_API_REFLEX_PASSWORD:$N8N_PATH" \
            "WAZUH_API_CA_PEM:$N8N_PATH"; do
  name=${pair%%:*}; path=${pair#*:}
  infisical_get "$name" "$path" "$WORK/$name"               # any failure aborts the run (no partial render)
done
unset INFISICAL_TOKEN
[ -s /dev/shm/reflex-n8n-api-key ] || { echo "provision: API key file /dev/shm/reflex-n8n-api-key missing" >&2; exit 66; }
mv /dev/shm/reflex-n8n-api-key "$WORK/api_key"
python3 -I /opt/reflex-ops/provision_n8n_reflex.py --work "$WORK" --mode "$MODE" \
  --templates /opt/reflex-ops/n8n --config /opt/reflex-ops/n8n/config.json --out /opt/reflex-ops/n8n/exports \
  --baseline /opt/reflex-ops/out/AT-064-baseline.txt
