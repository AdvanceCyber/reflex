#!/bin/bash
# render-secrets.sh runtime|deploy|restore-key <dir> — REQ-OPS-006, REQ-SEC-008, REQ-CISO-024
#
# Spec 11.3. Runs as root on the Reflex host from the deployed checkout (deploy.sh step 5,
# the 11.5 rotations, restore-test.sh). Fetches each allocated secret by exact
# name from the self-hosted vault (11.1 access block), validates it, and writes
# every file as 0440 root:<service gid> inside root:root 0750 service
# directories under /opt/reflex/secrets, so Compose bind-mounts each service's
# own copies and nothing else (1.3, 11.2). Any fetch, validation or allocation
# failure aborts the render. Values are never echoed; only names are printed.
# The work directory lives in /dev/shm and is shredded at exit (deletion check).
set -euo pipefail
umask 077
mode=${1:?usage: render-secrets.sh runtime|deploy|restore-key <dir>}
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)    # the deployed checkout (security/waivers.json)
ROOT=/opt/reflex/secrets
WORK=$(mktemp -d /dev/shm/reflex-render.XXXXXX)
cleanup() { find "$WORK" -type f -exec shred -u {} + 2>/dev/null || true; rm -rf "$WORK"
            if [ -e "$WORK" ]; then echo "render: cleanup FAILED for $WORK" >&2; exit 70; fi; }
trap cleanup EXIT
# shellcheck source=/dev/null  # installed beside the tools from deploy/common/infisical-access.sh; installed as /opt/reflex/bin/infisical-access.sh by deploy.sh
. /opt/reflex/bin/infisical-access.sh       # section 11.1 access block: infisical_login, infisical_get (self-hosted vault only)
# Site values come from the environment or, when unset, from the site file
# (deploy/site.env.example). The file is read as data, never sourced.
SITE_ENV=${REFLEX_SITE_ENV:-/etc/reflex/site.env}
site() {  # site <KEY>: the value from the environment, else the last KEY= line of $SITE_ENV
  local v=${!1:-}
  if [ -z "$v" ] && [ -r "$SITE_ENV" ]; then v=$(sed -n "s/^$1=//p" "$SITE_ENV" | tail -n 1); fi
  [ -n "$v" ] || { echo "$(basename "$0"): $1 is not set (environment or $SITE_ENV)" >&2; exit 78; }
  printf '%s' "$v"
}
export REFLEX_VAULT_ENV; REFLEX_VAULT_ENV=$(site REFLEX_VAULT_ENV)
declare -A FOLDER=(
  [runtime]=$(site REFLEX_VAULT_RUNTIME_PATH) [migrate]=$(site REFLEX_VAULT_MIGRATE_PATH)
  [restore]=$(site REFLEX_VAULT_RESTORE_PATH) [intake]=$(site REFLEX_VAULT_INTAKE_PATH)
  [engine]=$(site REFLEX_VAULT_ENGINE_PATH) [telegram]=$(site REFLEX_VAULT_TELEGRAM_PATH)
)
for f in "${FOLDER[@]}"; do
  [[ "$f" =~ ^/[A-Za-z0-9/_-]{1,128}$ ]] || { echo "render: vault folder $f is not a plain path" >&2; exit 78; }
done
TELEGRAM_NAME=$(site REFLEX_VAULT_TELEGRAM_NAME)
[[ "$TELEGRAM_NAME" =~ ^[A-Z][A-Z0-9_]{0,63}$ ]] || { echo "render: REFLEX_VAULT_TELEGRAM_NAME is not a secret name" >&2; exit 78; }
fetch() {  # fetch <slot> <NAME> [<file>] — exact name only, never a folder export; any failure aborts the render
  infisical_get "$2" "${FOLDER[$1]}" "$WORK/${3:-$2}"
  echo "$1:${3:-$2}" >> "$WORK/.fetched"     # the logical slot, so the 11.2 allocation check is site-free
}
login() { infisical_login "/etc/reflex/infisical/$(site "$1").env"; }
optional_sentinel() {  # optional_sentinel <NAME>: the stored value "none" means "no key" -> empty file (11.2, A-40)
  if [ "$(tr -d '\n' < "$WORK/$1")" = none ]; then : > "$WORK/$1"; fi
}
put() {  # put <service> <name> <gid> <source file>
  install -d -o root -g root -m 0750 "$ROOT/$1"
  install -o root -g "$3" -m 0440 "$4" "$ROOT/$1/$2.new" && mv -f "$ROOT/$1/$2.new" "$ROOT/$1/$2"
  echo "$1/$2" >> "$WORK/.rendered"
}
case "$mode" in
  runtime)
    login REFLEX_VAULT_RUNTIME_IDENTITY
    for n in REFLEX_DB_PASSWORD REFLEX_SESSION_SECRET REFLEX_ROLLBACK_TOKEN_KEY; do fetch runtime "$n"; done
    for n in REFLEX_ABUSEIPDB_API_KEY REFLEX_GREYNOISE_API_KEY; do
      fetch runtime "$n"; optional_sentinel "$n"; done                   # optional: must exist; "none" = no key
    fetch intake REFLEX_INTAKE_HMAC_KEY
    fetch engine REFLEX_DISPATCH_JWT_KEY
    fetch engine REFLEX_ENGINE_JWT_KEY
    fetch telegram "$TELEGRAM_NAME" TELEGRAM_BOT_TOKEN
    unset INFISICAL_TOKEN
    python3 -I /opt/reflex/bin/validate-secrets.py runtime "$WORK"            # ring grammar 5.3.1, key lengths
    # A provider key may be rendered only after its qa-real-service waiver is replaced by live evidence (10.6).
    python3 -I /opt/reflex/bin/validate-secrets.py enrichment-waivers "$REPO/security/waivers.json" "$WORK"
    python3 -I /opt/reflex/bin/scram-verifier.py < "$WORK/REFLEX_DB_PASSWORD" > "$WORK/verifier"
    for s in machine:10101 operator:10102 worker:10103 backup:10104; do
      put "${s%%:*}" db_app_password "${s#*:}" "$WORK/REFLEX_DB_PASSWORD"; done
    put migrate db_app_scram_verifier 10105 "$WORK/verifier"
    put machine intake_hmac_keyring 10101 "$WORK/REFLEX_INTAKE_HMAC_KEY"
    put machine engine_jwt_keyring 10101 "$WORK/REFLEX_ENGINE_JWT_KEY"
    put machine rollback_token_keyring 10101 "$WORK/REFLEX_ROLLBACK_TOKEN_KEY"
    put operator session_secret 10102 "$WORK/REFLEX_SESSION_SECRET"
    put worker dispatch_jwt_key 10103 "$WORK/REFLEX_DISPATCH_JWT_KEY"
    put worker rollback_token_keyring 10103 "$WORK/REFLEX_ROLLBACK_TOKEN_KEY"
    put worker telegram_bot_token 10103 "$WORK/TELEGRAM_BOT_TOKEN"
    put worker abuseipdb_api_key 10103 "$WORK/REFLEX_ABUSEIPDB_API_KEY"
    put worker greynoise_api_key 10103 "$WORK/REFLEX_GREYNOISE_API_KEY" ;;
  deploy)
    login REFLEX_VAULT_DEPLOY_IDENTITY
    fetch migrate REFLEX_DB_SUPERUSER_PASSWORD
    fetch migrate REFLEX_DB_OWNER_PASSWORD
    unset INFISICAL_TOKEN
    python3 -I /opt/reflex/bin/validate-secrets.py deploy "$WORK"
    put db db_superuser_password 10106 "$WORK/REFLEX_DB_SUPERUSER_PASSWORD"   # not 999: often systemd-oom's group on the host
    put migrate db_superuser_password 10105 "$WORK/REFLEX_DB_SUPERUSER_PASSWORD"
    put migrate db_owner_password 10105 "$WORK/REFLEX_DB_OWNER_PASSWORD" ;;
  restore-key)
    dest=${2:?restore-key needs a /dev/shm directory}; case "$dest" in /dev/shm/*) ;; *) exit 64;; esac
    login REFLEX_VAULT_DEPLOY_IDENTITY
    infisical_get REFLEX_BACKUP_AGE_PRIVATE_KEY "${FOLDER[restore]}" "$dest/age.key"   # aborts on any failure
    unset INFISICAL_TOKEN; chmod 0400 "$dest/age.key"; exit 0 ;;
  *) echo "usage: $0 runtime|deploy|restore-key <dir>" >&2; exit 64 ;;
esac
python3 -I /opt/reflex/bin/validate-secrets.py allocation "$mode" "$WORK/.fetched" "$WORK/.rendered"   # equals 11.2
echo "render-secrets: $mode rendered $(wc -l < "$WORK/.rendered") files (names only):"; cat "$WORK/.rendered"
