#!/usr/bin/env bash
# renew-wazuh-api-cert.sh — replace the Wazuh API certificate on the Wazuh host with one that names
# wazuh.manager, issued by a one-time CA that n8n trusts through its "Reflex Wazuh API CA"
# credential (P-10: renew; TLS verification on; spec 7.5, 9.7).
# [REQ-N8N-005, REQ-SEC-002, REQ-CISO-025]
#
# Operator-run on the Wazuh host, as root. Without --confirm it only prints what it found and what it
# would do. With --confirm:
#   1. generates a one-time CA (EC P-384, SHA-384, CA:TRUE pathlen 0) and a server key and
#      certificate (EC P-384, SHA-384, serverAuth, SAN DNS:wazuh.manager, DNS:localhost,
#      IP:127.0.0.1) in a 0700 directory in /dev/shm; checks the chain and the name;
#      destroys the CA key, so this CA can never sign anything else;
#   2. backs up the manager's current API certificate and key next to them (same owner and
#      mode, suffix .reflex-bak-<UTC>; the directory is root:wazuh 0770 on the persistent
#      API configuration volume);
#   3. installs the new pair at the paths the API itself is configured with (api.yaml
#      "https" section, read through the API's own Python), owner and mode copied from the
#      old files, each replaced by an atomic rename;
#   4. restarts ONLY the API daemon (wazuh-apid: SIGTERM to the pid in its pid file, then
#      /var/ossec/bin/wazuh-apid). No other manager daemon, no container restart;
#   5. checks from inside the manager that https://wazuh.manager:55000/ now verifies against
#      the new CA with the name checked and answers 401 without credentials, and that the
#      served certificate is the new one. Any failure after step 2 restores the backups,
#      restarts the API again and checks that the old certificate is served.
# Output (0700 directory, --out): wazuh-api-ca.pem (the CA certificate, public), server.crt,
# old-server.crt and record.txt. The CA PEM goes to the vault folder REFLEX_VAULT_N8N_PATH as
# WAZUH_API_CA_PEM; then scripts/wazuh-host/provision-n8n-reflex.sh all rebinds the n8n credential.
#
# Usage: renew-wazuh-api-cert.sh [--container NAME] [--days N] [--out DIR] [--confirm]
#   --container  manager container (default $REFLEX_MANAGER_CONTAINER or
#                single-node-wazuh.manager-1)
#   --days       server certificate validity, 1..825 (default 825); the CA gets 30 days more
#   --out        output directory, must not exist (default /root/reflex-wazuh-api-cert-<UTC>)
#   --confirm    make the change; without it nothing is written anywhere
# Environment: OPENSSL (default: openssl; OpenSSL 1.1.1 or later, not LibreSSL).
#   REFLEX_RENEW_TEST_FAIL_CHECK=1 makes step 5 fail, to exercise the rollback (tests only).
# Exit: 0 done (or dry run), 1 failed (rolled back when anything was installed), 64 usage.
# shellcheck disable=SC2016  # the single-quoted scripts run in the manager container
set -euo pipefail
umask 077

CONTAINER="${REFLEX_MANAGER_CONTAINER:-single-node-wazuh.manager-1}"
NAME="wazuh.manager"
DAYS=825
OUT=""
CONFIRM=0
OPENSSL="${OPENSSL:-openssl}"
SSL_DIR="/var/ossec/api/configuration/ssl"
WPY="/var/ossec/framework/python/bin/python3"
TS="$(date -u +%Y%m%dT%H%M%SZ)"

log() { printf '%s renew-wazuh-api-cert: %s\n' "$(date -u +%H:%M:%SZ)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
usage() { sed -n '/^# Usage:/,/^# Exit:/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 64; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --container) CONTAINER=${2:-}; shift 2 || usage ;;
    --days) DAYS=${2:-}; shift 2 || usage ;;
    --out) OUT=${2:-}; shift 2 || usage ;;
    --confirm) CONFIRM=1; shift ;;
    -h|--help) usage ;;
    *) log "unknown argument: $1"; usage ;;
  esac
done
[[ "$CONTAINER" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]] || die "bad --container"
[[ "$DAYS" =~ ^[0-9]{1,3}$ ]] && [ "$DAYS" -ge 1 ] && [ "$DAYS" -le 825 ] \
  || die "--days must be 1..825"
CA_DAYS=$((DAYS + 30))
[ -n "$OUT" ] || OUT="/root/reflex-wazuh-api-cert-$TS"
case "$OUT" in /*) ;; *) die "--out must be an absolute path" ;; esac

dx() { docker exec "$CONTAINER" "$@"; }

# ---------------------------------------------------------------- read-only checks
command -v docker >/dev/null || die "docker not found"
command -v "$OPENSSL" >/dev/null || die "openssl not found (set OPENSSL)"
ossl_version="$("$OPENSSL" version)"
case "$ossl_version" in
  "OpenSSL 1.1.1"*|"OpenSSL "[3-9].*) ;;
  *) die "need OpenSSL 1.1.1 or later, found: $ossl_version" ;;
esac
[ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null)" = "true" ] \
  || die "container $CONTAINER is not running"

# The paths the API is configured with (api.yaml "https", defaults applied by the API itself).
paths="$(dx "$WPY" -I -c '
from api import configuration as c
h = c.api_conf["https"]
print("yes" if h["enabled"] else "no", h["cert"], h["key"])' 2>/dev/null)" \
  || die "cannot read the API https configuration in $CONTAINER"
read -r https_on CERT KEY <<<"$paths"
[ "$https_on" = "yes" ] || die "the Wazuh API has https disabled; refusing"
for p in "$CERT" "$KEY"; do
  [[ "$p" =~ ^${SSL_DIR}/[A-Za-z0-9._-]+$ ]] || die "unexpected API certificate path: $p"
done
dx test -s "$CERT" || die "$CERT missing in $CONTAINER"
dx test -s "$KEY" || die "$KEY missing in $CONTAINER"
dx sh -c 'ls /var/ossec/var/run/wazuh-apid-*.pid >/dev/null 2>&1' \
  || die "wazuh-apid is not running in $CONTAINER (no pid file); refusing"

old_info="$(dx openssl x509 -in "$CERT" -noout -subject -enddate -fingerprint -sha256 \
  -ext subjectAltName 2>/dev/null || true)"
old_fp="$(dx openssl x509 -in "$CERT" -noout -fingerprint -sha256 | sed 's/^.*=//')"
log "container:        $CONTAINER"
log "openssl (host):   $ossl_version"
log "API certificate:  $CERT"
log "API key:          $KEY"
printf '%s\n' "$old_info" | sed 's/^/    current: /' >&2
log "plan: one-time CA (P-384/SHA-384, $CA_DAYS days) + server certificate for DNS:$NAME,"
log "      DNS:localhost, IP:127.0.0.1 ($DAYS days); back up as *.reflex-bak-$TS; install;"
log "      restart wazuh-apid only; check https://$NAME:55000/ verifies and answers 401."
log "output directory: $OUT"
if [ "$CONFIRM" -ne 1 ]; then
  log "dry run: nothing changed. Re-run with --confirm to renew."
  exit 0
fi

# ---------------------------------------------------------------- generate
[ ! -e "$OUT" ] || die "$OUT already exists"
mkdir -m 0700 "$OUT" || die "cannot create $OUT (its parent must exist)"
if [ -d /dev/shm ] && [ -w /dev/shm ]; then
  WORK="$(mktemp -d /dev/shm/reflex-wazuh-cert.XXXXXX)"
else
  WORK="$(mktemp -d)"
fi
chmod 0700 "$WORK"
destroy() {  # overwrite then remove private key material
  local f
  for f in "$@"; do
    [ -e "$f" ] || continue
    if command -v shred >/dev/null 2>&1; then shred -u "$f"; else rm -f "$f"; fi
  done
}
cleanup() { destroy "$WORK/ca.key" "$WORK/server.key.ec" "$WORK/server.key"; rm -rf "$WORK"; }
trap cleanup EXIT

cat > "$WORK/server.ext" <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:$NAME, DNS:localhost, IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF

log "generating the one-time CA and the server certificate"
"$OPENSSL" ecparam -name secp384r1 -genkey -noout -out "$WORK/ca.key" 2>/dev/null
"$OPENSSL" req -x509 -new -key "$WORK/ca.key" -sha384 -days "$CA_DAYS" \
  -subj "/O=Reflex/CN=Reflex Wazuh API CA $TS" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out "$WORK/ca.crt" 2>/dev/null
"$OPENSSL" ecparam -name secp384r1 -genkey -noout -out "$WORK/server.key.ec" 2>/dev/null
"$OPENSSL" pkcs8 -topk8 -nocrypt -in "$WORK/server.key.ec" -out "$WORK/server.key"
destroy "$WORK/server.key.ec"
"$OPENSSL" req -new -key "$WORK/server.key" -sha384 -subj "/O=Reflex/CN=$NAME" \
  -out "$WORK/server.csr" 2>/dev/null
serial="0x$("$OPENSSL" rand -hex 16)"
"$OPENSSL" x509 -req -in "$WORK/server.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" \
  -set_serial "$serial" -sha384 -days "$DAYS" -extfile "$WORK/server.ext" \
  -out "$WORK/server.crt" 2>/dev/null
destroy "$WORK/ca.key"  # one-time CA: it signs this certificate and nothing else

"$OPENSSL" verify -CAfile "$WORK/ca.crt" -purpose sslserver -verify_hostname "$NAME" \
  "$WORK/server.crt" >/dev/null || die "new certificate does not verify for $NAME"
"$OPENSSL" verify -CAfile "$WORK/ca.crt" -purpose sslserver -verify_ip 127.0.0.1 \
  "$WORK/server.crt" >/dev/null || die "new certificate does not verify for 127.0.0.1"
[ "$("$OPENSSL" x509 -in "$WORK/server.crt" -noout -pubkey)" = \
  "$("$OPENSSL" pkey -in "$WORK/server.key" -pubout)" ] || die "key and certificate differ"
new_fp="$("$OPENSSL" x509 -in "$WORK/server.crt" -noout -fingerprint -sha256 | sed 's/^.*=//')"

# ---------------------------------------------------------------- install, restart, check
restart_apid() {
  dx sh -c '
    for f in /var/ossec/var/run/wazuh-apid-*.pid; do
      [ -e "$f" ] || continue
      pid=$(cat "$f"); kill "$pid" 2>/dev/null || true
      i=0; while kill -0 "$pid" 2>/dev/null; do
        i=$((i+1)); [ "$i" -le 60 ] || { echo "wazuh-apid $pid did not stop" >&2; exit 3; }
        sleep 0.5
      done
      rm -f "$f"
    done
    /var/ossec/bin/wazuh-apid
    i=0; until ls /var/ossec/var/run/wazuh-apid-*.pid >/dev/null 2>&1; do
      i=$((i+1)); [ "$i" -le 60 ] || { echo "wazuh-apid did not start" >&2; exit 4; }
      sleep 0.5
    done'
}

# served_fp: SHA-256 fingerprint of the certificate the API serves on 127.0.0.1:55000.
served_fp() {
  dx sh -c 'openssl s_client -connect 127.0.0.1:55000 -servername "$1" </dev/null 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed "s/^.*=//"' sh "$NAME"
}

# check_new: the API answers 401 over a connection verified against the new CA by name, and
# serves the new certificate. Waits up to 60 s for the API to come up.
check_new() {
  local i code=""
  for i in $(seq 1 60); do
    code="$(docker exec -i "$CONTAINER" sh -c '
      f=$(mktemp); cat > "$f"
      curl -sS -o /dev/null -w "%{http_code}" --max-time 5 --cacert "$f" \
        --resolve "$1:55000:127.0.0.1" "https://$1:55000/" 2>/dev/null
      rm -f "$f"' sh "$NAME" < "$WORK/ca.crt" || true)"
    if [ "$code" = "401" ] && [ "$(served_fp)" = "$new_fp" ]; then
      log "https://$NAME:55000/ verifies against the new CA and answers 401 (after ${i}s)"
      return 0
    fi
    sleep 1
  done
  log "check failed: last status '${code:-none}', served $(served_fp || echo none)"
  return 1
}

# install_pair <cert src> <key src> <host|container>: the sources are host paths (docker cp)
# or paths inside the container; owner and mode come from the backups; atomic renames.
install_pair() {
  if [ "$3" = host ]; then
    docker cp "$1" "$CONTAINER:$CERT.reflex-new"
    docker cp "$2" "$CONTAINER:$KEY.reflex-new"
  else
    dx cp "$1" "$CERT.reflex-new"
    dx cp "$2" "$KEY.reflex-new"
  fi
  dx sh -c '
    set -e
    for p in "$1" "$2"; do
      chown --reference="$p.reflex-bak-$3" "$p.reflex-new"
      chmod --reference="$p.reflex-bak-$3" "$p.reflex-new"
    done
    mv -f "$2.reflex-new" "$2"
    mv -f "$1.reflex-new" "$1"' sh "$CERT" "$KEY" "$TS"
}

rollback() {
  log "rolling back to the previous certificate"
  install_pair "$CERT.reflex-bak-$TS" "$KEY.reflex-bak-$TS" container \
    || die "ROLLBACK FAILED: restore $CERT and $KEY from *.reflex-bak-$TS by hand"
  restart_apid || die "ROLLBACK: wazuh-apid did not restart; run /var/ossec/bin/wazuh-apid"
  local i
  for i in $(seq 1 60); do
    [ "$(served_fp)" = "$old_fp" ] && { log "previous certificate is served again"; return 0; }
    sleep 1
  done
  die "ROLLBACK: the previous certificate is not being served; check wazuh-apid"
}

log "backing up the current pair as *.reflex-bak-$TS"
dx sh -c 'cp -p "$1" "$1.reflex-bak-$3" && cp -p "$2" "$2.reflex-bak-$3"' sh "$CERT" "$KEY" "$TS"
docker cp "$CONTAINER:$CERT" "$OUT/old-server.crt"

log "installing the new pair"
if ! install_pair "$WORK/server.crt" "$WORK/server.key" host; then
  rollback; die "install failed; rolled back"
fi
log "restarting wazuh-apid only"
if ! restart_apid; then
  rollback; die "wazuh-apid restart failed; rolled back"
fi
if [ -n "${REFLEX_RENEW_TEST_FAIL_CHECK:-}" ] || ! check_new; then
  rollback; die "the new certificate did not check out; rolled back"
fi

cp "$WORK/ca.crt" "$OUT/wazuh-api-ca.pem"
cp "$WORK/server.crt" "$OUT/server.crt"
{
  echo "renewed_at: $TS"
  echo "container: $CONTAINER"
  echo "api_cert: $CERT"
  echo "api_key: $KEY"
  echo "backups: $CERT.reflex-bak-$TS $KEY.reflex-bak-$TS"
  echo "old_sha256: $old_fp"
  echo "new_sha256: $new_fp"
  echo "ca_sha256: $("$OPENSSL" x509 -in "$WORK/ca.crt" -noout -fingerprint -sha256 | sed 's/^.*=//')"
  "$OPENSSL" x509 -in "$WORK/server.crt" -noout -subject -issuer -startdate -enddate \
    -ext subjectAltName | sed 's/^/new: /'
} > "$OUT/record.txt"
chmod 0644 "$OUT/wazuh-api-ca.pem" "$OUT/server.crt" "$OUT/old-server.crt" "$OUT/record.txt"

log "done. Next:"
log "  1. store $OUT/wazuh-api-ca.pem as WAZUH_API_CA_PEM in the vault folder REFLEX_VAULT_N8N_PATH (site.env)"
log "  2. run scripts/wazuh-host/provision-n8n-reflex.sh all (replaces the n8n CA credential)"
log "  3. re-run scripts/preflight/p10-n8n-wazuh-cert.sh (expect authorized=true)"
log "  until step 2, n8n's Reflex workflows reject the Wazuh API (TLS verification is on)"
