#!/usr/bin/env bash
# infisical-access.sh — sourced, never executed; the shebang only declares the dialect to shellcheck (SC2148, critic N-6).
# Self-hosted vault only (REQ-CISO-024, critic H-3, M-8, L-4).
# Exact CLI flag and environment-variable spellings: VERIFY P-11.1 (failure action in Appendix C).
# The one vault Reflex may log in to: REFLEX_VAULT_URL from the environment or
# the site file (deploy/site.env.example), read as data, never sourced.
if [ -z "${REFLEX_VAULT_URL:-}" ] && [ -r "${REFLEX_SITE_ENV:-/etc/reflex/site.env}" ]; then
  REFLEX_VAULT_URL=$(sed -n 's/^REFLEX_VAULT_URL=//p' "${REFLEX_SITE_ENV:-/etc/reflex/site.env}" | tail -n 1)
fi
[[ "${REFLEX_VAULT_URL:-}" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]] \
  || { echo "infisical: REFLEX_VAULT_URL unset or not an https origin (site.env)" >&2; exit 1; }
# CLI telemetry off for every Reflex caller (erratum E-07). `infisical --help` (CLI 0.45.21): "opt out by
# setting INFISICAL_DISABLE_TELEMETRY=1 or DO_NOT_TRACK=1"; without it the CLI CONNECTs to app.posthog.com.
export INFISICAL_DISABLE_TELEMETRY=1 DO_NOT_TRACK=1
# shellcheck source=/dev/null  # infisical_login sources a credential file chosen at run time (11.1)
infisical_login() {  # infisical_login <credential file>: exports INFISICAL_TOKEN, or exits the calling shell 1 (see the subshell rule)
  local f=$1 tok
  { [ -f "$f" ] && [ -r "$f" ]; } || { echo "infisical: credential file $f missing or unreadable" >&2; exit 1; }
  set -a; . "$f"; set +a                    # export every variable, so the infisical child process sees them
  : "${INFISICAL_API_URL:?not set in credential file}" "${INFISICAL_PROJECT_ID:?not set in credential file}"
  : "${INFISICAL_UNIVERSAL_AUTH_CLIENT_ID:?not set in credential file}"
  : "${INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET:?not set in credential file}"
  [ "$INFISICAL_API_URL" = "$REFLEX_VAULT_URL" ] \
    || { echo "infisical: INFISICAL_API_URL is not $REFLEX_VAULT_URL; refusing to log in" >&2; exit 1; }
  # client ID and secret are read from the exported environment, never argv (/proc/<pid>/cmdline)
  tok=$(infisical login --method=universal-auth --domain "$INFISICAL_API_URL" --plain --silent) \
    || { echo "infisical: login to $INFISICAL_API_URL failed" >&2; exit 1; }
  [ -n "$tok" ] || { echo "infisical: login returned an empty token" >&2; exit 1; }
  unset INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET
  export INFISICAL_TOKEN=$tok               # the CLI reads the access token from the environment, never argv
  unset tok
}
infisical_get() {  # infisical_get <NAME> <PATH> <dest>: exact name, never a folder export; dest appears only on success
  infisical secrets get "$1" --projectId "$INFISICAL_PROJECT_ID" --env "${REFLEX_VAULT_ENV:-prod}" --path "$2" \
      --domain "$INFISICAL_API_URL" --plain --silent > "$3.part" \
    || { echo "infisical: get $2:$1 failed (CLI error above)" >&2; rm -f "$3.part"; exit 1; }
  [ -s "$3.part" ] || { echo "infisical: get $2:$1 returned an empty value" >&2; rm -f "$3.part"; exit 1; }
  mv -f "$3.part" "$3"
}
