#!/usr/bin/env bash
# restore-test.sh: restore the newest encrypted Reflex dump into a throwaway
# PostgreSQL and verify the ledger chain (spec 12.3) [REQ-OPS-005, REQ-CISO-037].
#
# Usage (root on the Reflex host, from the deployed checkout): scripts/ops/restore-test.sh
#
#  1. WORK on /dev/shm with an EXIT trap (shred, deletion check);
#     `render-secrets.sh restore-key "$WORK"` writes the age key there.
#  2. The newest /var/backups/reflex/reflex-*.dump.age is decrypted into WORK.
#  3. `docker network create --internal reflex-restore-$$` (no egress, nothing
#     published); the derived `$REFLEX_PG_IMAGE` (erratum E-02, the production
#     db image) as 999:999 on a tmpfs data directory; roles from
#     migrations/bootstrap.sql, which also creates the reflex schema (owned by
#     reflex_owner, which may not create schemas); `pg_restore --no-owner
#     --role=reflex_owner` with the dump's own SCHEMA entry left out of the
#     TOC list, so objects, data and grants land in the bootstrap schema.
#  4. `reflex ledger verify --dsn postgresql://postgres@reflex-restore-$$/reflex`
#     from a one-off reflex image container attached only to that network, the
#     password in a PGPASSFILE on /dev/shm (tmpfs) mounted read-only.
#  5. Prints {ok, entries_checked, head_seq, status_ledger_head_seq, dump, ...};
#     exit 0 only if ok is true and head_seq >= the status file's
#     ledger_head_seq. The trap removes both containers and the network, shreds
#     the key and the plaintext dump, and fails the run if any of them remains.
#
# Inputs (defaults are the production paths): REFLEX_BACKUP_DIR
# (/var/backups/reflex), REFLEX_IMAGE_ENV (/opt/reflex/image.env, written by
# deploy.sh: REFLEX_IMAGE and REFLEX_PG_IMAGE), REFLEX_BACKUP_STATUS_VOLUME
# (reflex_reflex-backup-status), REFLEX_RENDER_SECRETS
# (<checkout>/deploy/reflex-host/render-secrets.sh).
set -euo pipefail
umask 077

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
backup_dir="${REFLEX_BACKUP_DIR:-/var/backups/reflex}"
image_env="${REFLEX_IMAGE_ENV:-/opt/reflex/image.env}"
status_volume="${REFLEX_BACKUP_STATUS_VOLUME:-reflex_reflex-backup-status}"
render="${REFLEX_RENDER_SECRETS:-$root/deploy/reflex-host/render-secrets.sh}"
bootstrap="$root/migrations/bootstrap.sql"
net="reflex-restore-$$"
db="reflex-restore-$$"
verifier="reflex-restore-verify-$$"
pg_uid=999      # the postgres user of the official image and of reflex-postgres
reflex_uid=10001

die() { echo "restore-test: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root"
[ -r "$bootstrap" ] || die "missing $bootstrap"
[ -x "$render" ] || die "missing $render"

# image.env is parsed, never sourced.
reflex_image="$(sed -n 's/^REFLEX_IMAGE=//p' "$image_env" | tail -n 1)"
pg_image="$(sed -n 's/^REFLEX_PG_IMAGE=//p' "$image_env" | tail -n 1)"
[[ "$reflex_image" =~ ^reflex:[A-Za-z0-9._-]+$ ]] || die "REFLEX_IMAGE in $image_env is not reflex:<tag>"
[[ "$pg_image" =~ ^reflex-postgres:[A-Za-z0-9._-]+$ ]] || die "REFLEX_PG_IMAGE in $image_env is not reflex-postgres:<tag>"

WORK=""
cleanup() {
  local rc=$?
  docker rm -f "$verifier" "$db" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  if [ -n "$WORK" ] && [ -d "$WORK" ]; then
    find "$WORK" -type f -exec shred -u -z {} + 2>/dev/null || true
    rmdir -- "$WORK" 2>/dev/null || true
    if [ -e "$WORK" ]; then
      echo "restore-test: $WORK still exists after cleanup" >&2
      rc=1
    fi
  fi
  if docker network inspect "$net" >/dev/null 2>&1; then
    echo "restore-test: network $net still exists after cleanup" >&2
    rc=1
  fi
  if docker container inspect "$db" >/dev/null 2>&1; then
    echo "restore-test: container $db still exists after cleanup" >&2
    rc=1
  fi
  exit "$rc"
}
trap cleanup EXIT

# 1. Work directory and the age key.
WORK="$(mktemp -d /dev/shm/reflex-restore.XXXXXX)"
"$render" restore-key "$WORK"
[ -s "$WORK/age.key" ] || die "render-secrets.sh restore-key wrote no age key"

# The status file's ledger_head_seq (a lower bound taken before the dump).
status_seq="$(docker run --rm --network none -v "$status_volume:/status:ro" "$reflex_image" \
  python -I -c 'import json; print(int(json.load(open("/status/backup-status.json"))["ledger_head_seq"]))')"
[[ "$status_seq" =~ ^[0-9]+$ ]] || die "status file has no ledger_head_seq"

# 2. Newest dump (names sort by their UTC timestamp).
newest="$(find "$backup_dir" -maxdepth 1 -type f -name 'reflex-*.dump.age' | sort | tail -n 1)"
[ -n "$newest" ] || die "no reflex-*.dump.age in $backup_dir"
age -d -i "$WORK/age.key" "$newest" > "$WORK/db.dump" || die "cannot decrypt $newest"

# 3. Throwaway database on an internal network.
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$WORK/pgpw"
chown "$pg_uid:$pg_uid" "$WORK/pgpw"
chmod 0400 "$WORK/pgpw"
chmod 0444 "$WORK/db.dump"
docker network create --internal "$net" >/dev/null
# As 999:999 from the start, like the db service: reflex-postgres has no gosu (E-02).
docker run -d --rm --name "$db" --network "$net" --user "$pg_uid:$pg_uid" \
  --tmpfs "/var/lib/postgresql/data:rw,size=2g,uid=$pg_uid,gid=$pg_uid,mode=0700" \
  -e POSTGRES_DB=reflex -e POSTGRES_PASSWORD_FILE=/run/restore/pgpw \
  -v "$WORK/pgpw:/run/restore/pgpw:ro" -v "$WORK/db.dump:/restore/db.dump:ro" \
  "$pg_image" >/dev/null
ready=0
for _ in $(seq 1 60); do
  if docker exec "$db" pg_isready -q -U postgres -d reflex -h 127.0.0.1; then ready=1; break; fi
  sleep 1
done
[ "$ready" -eq 1 ] || die "restore database did not become ready"
docker exec -i "$db" psql -q -U postgres -d reflex -v ON_ERROR_STOP=1 -f - < "$bootstrap" >/dev/null
docker exec "$db" sh -c \
  "pg_restore -l /restore/db.dump | grep -v ' SCHEMA - reflex ' > /tmp/restore.toc" \
  || die "pg_restore could not list the dump"
docker exec "$db" pg_restore -U postgres --no-owner --role=reflex_owner --exit-on-error \
  -L /tmp/restore.toc -d reflex /restore/db.dump || die "pg_restore failed"

# 4. Verify from a one-off reflex container that reaches only the restore database.
printf '%s:5432:reflex:postgres:%s\n' "$db" "$(cat "$WORK/pgpw")" > "$WORK/pgpass"
chown "$reflex_uid:$reflex_uid" "$WORK/pgpass"
chmod 0400 "$WORK/pgpass"
verify_rc=0
docker run --rm --name "$verifier" --network "$net" -e PGPASSFILE=/run/restore/pgpass \
  -v "$WORK/pgpass:/run/restore/pgpass:ro" "$reflex_image" \
  reflex ledger verify --dsn "postgresql://postgres@$db/reflex" > "$WORK/verify.json" || verify_rc=$?

# 5. Result.
python3 -I - "$WORK/verify.json" "$status_seq" "$newest" "$verify_rc" <<'PY'
import json
import sys

path, status_seq, dump, rc = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
try:
    with open(path, encoding="utf-8") as fh:
        result = json.load(fh)
except (OSError, ValueError):
    result = {}
head = result.get("head_seq")
ok = result.get("ok") is True and rc == 0 and isinstance(head, int) and head >= status_seq
print(json.dumps({"ok": result.get("ok"), "entries_checked": result.get("entries_checked"),
                  "head_seq": head, "status_ledger_head_seq": status_seq, "dump": dump,
                  "first_break_seq": result.get("first_break_seq"), "pass": ok}))
sys.exit(0 if ok else 1)
PY
