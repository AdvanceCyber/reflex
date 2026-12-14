#!/bin/bash
# deploy.sh <commit> — REQ-OPS-001, REQ-OPS-009, REQ-OPS-011, REQ-CISO-029 (spec 11.4)
#
# Run as root on the Reflex host from a clean checkout at the pinned commit, under an
# impact-ledger entry. Every step stops the script on failure (set -e), and a
# step's own check prints the reason. The checkout is the directory two levels
# above this script. Steps (spec 11.4):
#   1. clean checkout at <commit>
#   2. build reflex:<version>-<gitsha> and reflex-postgres:16-<gitsha> (FROM the
#      postgres:16 digest in image-lock.json, erratum E-02), write
#      /opt/reflex/image-lock.json and image.env (previous copies kept as *.prev)
#   3. install compose.yaml, reflex.env, the unit, the /usr/local/sbin scripts and
#      /opt/reflex/bin tools with the owners and modes of spec 1.9; daemon-reload
#   4. create /var/log/reflex, /var/backups/reflex, /opt/reflex/exchange if absent
#   5. render-secrets.sh deploy, then runtime
#   6. reflex-netfilter.sh apply; install the CSF post-hook line (H2-D)
#   7. enable and restart reflex-compose.service; enable reflex-watchdog.timer (E-04)
#   8. verify: services healthy, netfilter check, exactly the three publishes,
#      `reflex status` exits 0
# Rollback (spec 11.4): systemctl stop reflex-compose.service; restore
# /opt/reflex/image-lock.json.prev and image.env.prev; systemctl start reflex-compose.service.
set -euo pipefail
umask 027

commit=${1:?usage: deploy.sh <full 40-hex commit>}
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "deploy: commit must be a full 40-hex SHA" >&2; exit 64; }
[ "$(id -u)" -eq 0 ] || { echo "deploy: must run as root" >&2; exit 1; }

REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
BASE=/opt/reflex
SBIN=/usr/local/sbin
UNIT=/etc/systemd/system/reflex-compose.service
# Site values come from the environment or, when unset, from the site file
# (deploy/site.env.example). The file is read as data, never sourced.
SITE_ENV=${REFLEX_SITE_ENV:-/etc/reflex/site.env}
site() {  # site <KEY>: the value from the environment, else the last KEY= line of $SITE_ENV
  local v=${!1:-}
  if [ -z "$v" ] && [ -r "$SITE_ENV" ]; then v=$(sed -n "s/^$1=//p" "$SITE_ENV" | tail -n 1); fi
  [ -n "$v" ] || { echo "$(basename "$0"): $1 is not set (environment or $SITE_ENV)" >&2; exit 78; }
  printf '%s' "$v"
}
# The site's own settings: /etc/reflex/site.env (deploy/site.env.example) plus the
# reflex.env and watchdog.env beside it (deploy/reflex-host/*.example). Never in git.
SITE_DIR=$(dirname "$SITE_ENV")
for f in "$SITE_ENV" "$SITE_DIR/reflex.env" "$SITE_DIR/watchdog.env"; do
  [ -f "$f" ] || { echo "deploy: site file $f missing (copy it from the matching .example)" >&2; exit 78; }
done
MESH_IP=$(site REFLEX_MESH_IP)
[[ "$MESH_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "deploy: REFLEX_MESH_IP is not an IPv4 address" >&2; exit 78; }
CSF_HOOK=$(sed -n 's/^REFLEX_CSF_HOOK=//p' "$SITE_ENV" | tail -n 1)   # empty: no CSF on this host
CSF_LINE=". $SBIN/csfpost-reflex.sh  # reflex REQ-CISO-017 (spec 1.7)"
MESH_PUBLISH="$MESH_IP:8470"
step() { printf '\n== deploy step %s\n' "$1"; }

# ------------------------------------------------------------------ step 1
step "1: clean checkout at $commit"
dirty=$(git -C "$REPO" status --porcelain)
[ -z "$dirty" ] || { echo "deploy: checkout $REPO is not clean:" >&2; echo "$dirty" >&2; exit 1; }
head=$(git -C "$REPO" rev-parse HEAD)
[ "$head" = "$commit" ] || { echo "deploy: HEAD is $head, expected $commit" >&2; exit 1; }
# The backup recipient must be a real age public key before an image is built (12.3).
RECIPIENT="$SITE_DIR/backup-age-recipient.txt"
[ -f "$RECIPIENT" ] || { echo "deploy: $RECIPIENT missing (copy deploy/reflex-host/backup-age-recipient.txt.example)" >&2; exit 78; }
recipients=$(grep -cE '^age1[0-9a-z]{58}$' "$RECIPIENT" || true)
others=$(grep -vcE '^(#.*|age1[0-9a-z]{58}|)$' "$RECIPIENT" || true)
[ "$recipients" -eq 1 ] && [ "$others" -eq 0 ] \
  || { echo "deploy: $RECIPIENT must hold exactly one age1 recipient line" >&2; exit 1; }

# ------------------------------------------------------------------ step 2
step "2: build the images and record the lock"
version=$(python3 -I -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["project"]["version"])' \
  "$REPO/pyproject.toml")
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "deploy: pyproject version malformed" >&2; exit 1; }
image="reflex:${version}-${commit:0:12}"
pg_image="reflex-postgres:16-${commit:0:12}"
pg_digest=$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["digests"]["postgres"]["digest"])' \
  "$REPO/deploy/reflex-host/image-lock.json")
[[ "$pg_digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "deploy: postgres digest malformed in image-lock.json" >&2; exit 1; }
grep -qxF "FROM postgres:16@$pg_digest AS patched" "$REPO/deploy/postgres/Dockerfile" \
  || { echo "deploy: deploy/postgres/Dockerfile is not FROM postgres:16@$pg_digest" >&2; exit 1; }
docker build -f "$REPO/deploy/docker/Dockerfile" -t "$image" "$REPO"
# The derived PostgreSQL image (erratum E-02): the base stays digest-pinned; the
# Debian updates it takes are whatever the archive serves at build time.
docker build -f "$REPO/deploy/postgres/Dockerfile" -t "$pg_image" "$REPO"
image_id=$(docker image inspect --format '{{.Id}}' "$image")
[[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "deploy: unexpected image ID $image_id" >&2; exit 1; }
pg_image_id=$(docker image inspect --format '{{.Id}}' "$pg_image")
[[ "$pg_image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "deploy: unexpected image ID $pg_image_id" >&2; exit 1; }
install -d -o root -g root -m 0750 "$BASE"
for f in image-lock.json image.env; do
  if [ -f "$BASE/$f" ]; then cp -p "$BASE/$f" "$BASE/$f.prev"; fi
done
python3 -I - "$REPO/deploy/reflex-host/image-lock.json" "$BASE/image-lock.json.new" "$image" "$image_id" "$commit" \
  "$pg_image" "$pg_image_id" <<'PY'
import datetime as dt, json, sys
src, dst, image, image_id, commit, pg_image, pg_image_id = sys.argv[1:8]
lock = json.load(open(src, encoding="utf-8"))
lock.update(image=image, image_id=image_id, commit=commit,
            pg_image=pg_image, pg_image_id=pg_image_id,
            built_at=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
with open(dst, "w", encoding="utf-8") as fh:
    json.dump(lock, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY
printf 'REFLEX_IMAGE=%s\nREFLEX_PG_IMAGE=%s\nREFLEX_MESH_IP=%s\n' "$image" "$pg_image" "$MESH_IP" \
  > "$BASE/image.env.new"
chown root:root "$BASE/image-lock.json.new" "$BASE/image.env.new"
chmod 0640 "$BASE/image-lock.json.new" "$BASE/image.env.new"
mv -f "$BASE/image-lock.json.new" "$BASE/image-lock.json"
mv -f "$BASE/image.env.new" "$BASE/image.env"
# Compose reads .env from the project directory for interpolation, so every
# `docker compose -p reflex -f /opt/reflex/compose.yaml …` (the unit's ExecStop,
# runbook commands) sees the same two non-secret values without --env-file.
ln -sfn image.env "$BASE/.env"
echo "deploy: $image = $image_id; $pg_image = $pg_image_id (FROM postgres:16@$pg_digest)"

# ------------------------------------------------------------------ step 3
step "3: install files (spec 1.9)"
install -o root -g root -m 0640 "$REPO/deploy/reflex-host/compose.yaml" "$BASE/compose.yaml"
install -o root -g root -m 0640 "$SITE_DIR/reflex.env" "$BASE/reflex.env"
install -o root -g root -m 0644 "$RECIPIENT" "$BASE/backup-age-recipient.txt"   # public key only
install -o root -g root -m 0644 "$REPO/deploy/reflex-host/reflex-compose.service" "$UNIT"
for s in reflex-wait-mesh.sh reflex-netfilter.sh reflex-compose-up.sh csfpost-reflex.sh; do
  install -o root -g root -m 0750 "$REPO/deploy/reflex-host/$s" "$SBIN/$s"
done
install -d -o root -g root -m 0750 "$BASE/bin"
install -o root -g root -m 0750 "$REPO/deploy/reflex-host/validate-secrets.py" "$BASE/bin/validate-secrets.py"
install -o root -g root -m 0750 "$REPO/deploy/reflex-host/scram-verifier.py" "$BASE/bin/scram-verifier.py"
install -o root -g root -m 0750 "$REPO/deploy/common/infisical-access.sh" "$BASE/bin/infisical-access.sh"
install -d -o root -g root -m 0750 "$BASE/secrets"
# Uptime watchdog (erratum E-04, WP-29): host units, runner, settings and the
# standard-library copy of its modules (deploy/reflex-host/watchdog-files.txt), one
# directory per commit behind the symlink lib (a rollback re-points it).
install -o root -g root -m 0644 "$REPO/deploy/reflex-host/reflex-watchdog.service" /etc/systemd/system/reflex-watchdog.service
install -o root -g root -m 0644 "$REPO/deploy/reflex-host/reflex-watchdog.timer" /etc/systemd/system/reflex-watchdog.timer
install -o root -g root -m 0750 "$REPO/deploy/reflex-host/reflex-watchdog" "$SBIN/reflex-watchdog"
install -o root -g root -m 0755 "$REPO/deploy/reflex-host/reflex-watchdog-status" "$SBIN/reflex-watchdog-status"
install -o root -g root -m 0640 "$SITE_DIR/watchdog.env" "$BASE/watchdog.env"
wd_lib="$BASE/watchdog/lib-${commit:0:12}"
install -d -o root -g root -m 0750 "$BASE/watchdog" "$wd_lib"
while IFS= read -r f; do
  case "$f" in ''|'#'*) continue ;; esac
  install -D -o root -g root -m 0640 "$REPO/src/$f" "$wd_lib/$f"
done < "$REPO/deploy/reflex-host/watchdog-files.txt"
find "$wd_lib" -type d -exec chmod 0750 {} +
ln -sfn "lib-${commit:0:12}" "$BASE/watchdog/lib"
systemctl daemon-reload

# ------------------------------------------------------------------ step 4
step "4: data directories"
[ -d /var/log/reflex ] || install -d -o 10001 -g root -m 0750 /var/log/reflex
[ -d /var/backups/reflex ] || install -d -o 10001 -g 10104 -m 0700 /var/backups/reflex
[ -d "$BASE/exchange" ] || install -d -o root -g 10103 -m 0750 "$BASE/exchange"
install -d -o root -g root -m 0700 /var/lib/reflex-watchdog          # state, spool, lock (E-04)
install -d -o root -g root -m 0755 /var/lib/reflex-watchdog-status   # public status for the dead-man (E-04)

# ------------------------------------------------------------------ step 5
step "5: render secrets (deploy, then runtime)"
"$REPO/deploy/reflex-host/render-secrets.sh" deploy
"$REPO/deploy/reflex-host/render-secrets.sh" runtime

# ------------------------------------------------------------------ step 6
step "6: packet filter and CSF post hook"
"$SBIN/reflex-netfilter.sh" apply
if [ -n "$CSF_HOOK" ]; then
  [ -f "$CSF_HOOK" ] || { echo "deploy: REFLEX_CSF_HOOK $CSF_HOOK missing: stop and escalate" >&2; exit 1; }
  if ! grep -qxF "$CSF_LINE" "$CSF_HOOK"; then
    [ -f "$CSF_HOOK.reflex-prev" ] || cp -p "$CSF_HOOK" "$CSF_HOOK.reflex-prev"
    printf '%s\n' "$CSF_LINE" >> "$CSF_HOOK"                # appended, never a replacement (1.7, A-02)
  fi
  grep -qxF "$CSF_LINE" "$CSF_HOOK" || { echo "deploy: CSF hook line missing from $CSF_HOOK" >&2; exit 1; }
fi

# ------------------------------------------------------------------ step 7
step "7: enable and restart reflex-compose.service"
systemctl enable reflex-compose.service
systemctl restart reflex-compose.service
systemctl enable --now reflex-watchdog.timer

# ------------------------------------------------------------------ step 8
step "8: verify"
compose=(docker compose -p reflex -f "$BASE/compose.yaml" --env-file "$BASE/image.env")
"${compose[@]}" ps --all --format json > "$BASE/.deploy-ps.json"
python3 -I - "$BASE/.deploy-ps.json" <<'PY'
import json, sys
text = open(sys.argv[1], encoding="utf-8").read().strip()
rows = json.loads(text) if text.startswith("[") else [json.loads(l) for l in text.splitlines() if l.strip()]
expected = {"db", "migrate", "reflex-machine", "reflex-operator", "reflex-worker", "reflex-backup"}
seen = {r["Service"]: r for r in rows}
bad = []
for svc in sorted(expected):
    r = seen.get(svc)
    if r is None:
        bad.append(f"{svc}: missing")
    elif svc == "migrate":
        if r.get("State") != "exited" or int(r.get("ExitCode", 1)) != 0:
            bad.append(f"migrate: state {r.get('State')} exit {r.get('ExitCode')}")
    elif r.get("State") != "running" or r.get("Health") != "healthy":
        bad.append(f"{svc}: state {r.get('State')} health {r.get('Health')}")
for line in bad:
    print("deploy verify:", line, file=sys.stderr)
print("deploy verify: services", "FAILED" if bad else "healthy")
sys.exit(1 if bad else 0)
PY
rm -f "$BASE/.deploy-ps.json"
"$SBIN/reflex-netfilter.sh" check
publishes=$(ss -H -tln '( sport = :8470 or sport = :8472 )' | awk '{print $4}' | sort -u)
expected_publishes=$(printf '%s\n' "127.0.0.1:8470" "127.0.0.1:8472" "$MESH_PUBLISH" | sort -u)
if [ "$publishes" != "$expected_publishes" ]; then
  echo "deploy verify: listeners on 8470/8472 are:" >&2; echo "$publishes" >&2; exit 1
fi
"${compose[@]}" exec -T reflex-worker reflex status >/dev/null
systemctl is-active --quiet reflex-watchdog.timer \
  || { echo "deploy verify: reflex-watchdog.timer is not active" >&2; exit 1; }
echo "deploy: $image deployed and verified (commit $commit)"
