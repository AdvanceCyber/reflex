#!/usr/bin/env bash
# check-secret-leak.sh: host-scoped leak scan (spec 10.4) [REQ-SEC-009, REQ-CISO-013, REQ-OPS-003].
#
#   check-secret-leak.sh --host reflex [--project reflex] [--db --since <iso>] [--extra-patterns FILE|-]
#                        [--secrets-dir DIR] [--log-dir DIR] [--opt-dir DIR|-] [--repo DIR|-]
#                        [--tmp DIR|-] [--shm DIR|-] [--exclude PATH]... [--compose-file FILE]
#   check-secret-leak.sh --host wazuh --secrets-dir <provisioning /dev/shm dir> [--n8n-data DIR]
#                        [--nginx-log-dir DIR] [--integrations-log FILE] [--extra-patterns FILE|-]
#
# The pattern file is built from the current secret values without printing them: every file
# under --secrets-dir (reflex: the rendered /opt/reflex/secrets; wazuh: the provisioning run's own
# /dev/shm work directory), each key of a `v1;active=...` ring on its own line, plus the captured
# rollback and dispatch tokens (`--db`: `reflex security leak-export`, 12.8) and --extra-patterns.
# It lives in a mktemp directory under /dev/shm (else $TMPDIR) with mode 0600 and is shredded on
# EXIT. Every location is scanned with `grep -F -f <pattern file> -c` and with the three 10.4
# expressions (JWT, bot token, key ring), except the repository checkout, which carries the 10.4
# redaction table and fixture samples of those very shapes in docs/ and tests/ and is scanned with
# the fixed strings only. Output is one line per location ("ok" or "HIT" with counts), never a
# value; any non-zero count exits 1. Exit 64 on bad usage.
#
# reflex locations: `docker inspect` and `docker history --no-trunc` of every container and image of
# the compose project, `docker compose -p <project> logs`, --log-dir, --opt-dir minus secrets/,
# the repository checkout, --tmp, --shm (minus the pattern directory), and with --db the
# DB-resident text through `reflex security leak-scan-db` (ledger, telegram_messages,
# dispatch_attempts, runs). wazuh locations: the nginx reflex-8471.*.log files, integrations.log,
# the n8n data mount, the committed workflow exports (n8n/ of the checkout), --tmp and --shm.
# The n8n executions export (`--n8n-executions`, Phase 2 AT-020 at WP-28) is not part of this
# script yet: it needs the QA read key and the P-05.1 endpoint names, and the flag exits 64.
#
# --detail (AT-020 driver, WP-26): after a tree location reports HIT, one line per matching file:
#   file <location> path=<path> owner=<user> size=<bytes> mtime=<ISO Z> fixed=<n> regex=<n>
#        jwt=<n> bot=<n> ring=<n>
# (counts are matching lines, as for the location; metadata and counts only, never a value), so
# the driver can tell a file that is not Reflex's from a Reflex leak.
set -euo pipefail
umask 077

usage() { printf 'check-secret-leak.sh: %s\n' "$1" >&2; exit 64; }

HOST="" PROJECT="reflex" COMPOSE_FILE_ARG="" DB=0 SINCE="" EXTRA="" DETAIL=0
SECRETS_DIR="" LOG_DIR="/var/log/reflex" OPT_DIR="/opt/reflex" TMP_DIR="/tmp" SHM_DIR="/dev/shm"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
N8N_DATA="" NGINX_LOG_DIR="/var/log/nginx" INTEGRATIONS_LOG="/var/ossec/logs/integrations.log"
EXCLUDES=()
while [ $# -gt 0 ]; do
  case "$1" in
    --host) HOST="${2:-}"; shift 2 ;;
    --project) PROJECT="${2:-}"; shift 2 ;;
    --compose-file) COMPOSE_FILE_ARG="${2:-}"; shift 2 ;;
    --db) DB=1; shift ;;
    --detail) DETAIL=1; shift ;;
    --since) SINCE="${2:-}"; shift 2 ;;
    --extra-patterns) EXTRA="${2:-}"; shift 2 ;;
    --secrets-dir) SECRETS_DIR="${2:-}"; shift 2 ;;
    --log-dir) LOG_DIR="${2:-}"; shift 2 ;;
    --opt-dir) OPT_DIR="${2:-}"; shift 2 ;;
    --repo) REPO_DIR="${2:-}"; shift 2 ;;
    --tmp) TMP_DIR="${2:-}"; shift 2 ;;
    --shm) SHM_DIR="${2:-}"; shift 2 ;;
    --exclude) EXCLUDES+=("${2:-}"); shift 2 ;;
    --n8n-data) N8N_DATA="${2:-}"; shift 2 ;;
    --nginx-log-dir) NGINX_LOG_DIR="${2:-}"; shift 2 ;;
    --integrations-log) INTEGRATIONS_LOG="${2:-}"; shift 2 ;;
    --n8n-executions) usage "--n8n-executions is not implemented in this script yet (WP-28 scope)" ;;
    *) usage "unknown argument $1" ;;
  esac
done
case "$HOST" in
  reflex) SECRETS_DIR="${SECRETS_DIR:-/opt/reflex/secrets}" ;;
  wazuh) [ -n "$SECRETS_DIR" ] || usage "--host wazuh needs --secrets-dir (the provisioning /dev/shm directory)" ;;
  *) usage "--host must be reflex or wazuh" ;;
esac
[[ "$PROJECT" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || usage "bad --project"
[ -d "$SECRETS_DIR" ] || usage "secrets directory $SECRETS_DIR is missing"
if [ "$DB" = 1 ]; then
  [ "$HOST" = reflex ] || usage "--db is a reflex-host option"
  [[ "$SINCE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+(Z|[+-][0-9:]+)$ ]] || usage "--db needs --since <ISO 8601>"
fi

work_root=/dev/shm
[ -d "$work_root" ] && [ -w "$work_root" ] || work_root="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "${work_root%/}/reflex-leakscan.XXXXXXXX")"
PAT="$WORK/patterns" RE="$WORK/regex"
cleanup() {
  if command -v shred >/dev/null 2>&1; then
    find "$WORK" -type f -exec shred -u {} + 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT
EXCLUDES+=("$WORK")

# ------------------------------------------------------------------ patterns (never printed)
python3 -I - "$SECRETS_DIR" "$PAT" <<'PY'
import os, sys
root, out = sys.argv[1], sys.argv[2]
values = set()
for base, _dirs, files in os.walk(root):
    for name in files:
        try:
            with open(os.path.join(base, name), encoding="utf-8") as handle:
                text = handle.read().strip()
        except (OSError, UnicodeDecodeError):
            continue
        if not text:
            continue
        values.add(text)
        if text.startswith("v1;active="):
            for part in text.split(";")[2:]:
                if "=" in part:
                    values.add(part.split("=", 1)[1])
        for line in text.splitlines():
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                values.add(line.split("=", 1)[1].strip())
            elif line:
                values.add(line)
values = sorted(v for v in values if len(v) >= 12)
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as handle:
    handle.write("".join(v + "\n" for v in values))
PY

compose() {
  if [ -n "$COMPOSE_FILE_ARG" ]; then
    docker compose -p "$PROJECT" -f "$COMPOSE_FILE_ARG" "$@"
  else
    docker compose -p "$PROJECT" "$@"
  fi
}

if [ "$DB" = 1 ]; then
  compose exec -T reflex-worker reflex security leak-export --kind tokens --since "$SINCE" \
    >>"$PAT" 2>/dev/null || { echo "leak-export failed" >&2; exit 2; }
fi
if [ -n "$EXTRA" ]; then
  if [ "$EXTRA" = "-" ]; then cat >>"$PAT"; else cat -- "$EXTRA" >>"$PAT"; fi
fi
sed -i.bak '/^[[:space:]]*$/d' "$PAT" && rm -f "$PAT.bak"
[ -s "$PAT" ] || { echo "no secret values found under $SECRETS_DIR" >&2; exit 2; }
cat >"$RE" <<'RX'
eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}
bot[0-9]+:[A-Za-z0-9_-]{30,}
[0-9]{8,10}:[A-Za-z0-9_-]{35}
v1;active=k[0-9]{1,4}
RX
printf 'patterns: %s fixed strings, %s expressions (values not shown)\n' \
  "$(wc -l <"$PAT" | tr -d ' ')" "$(wc -l <"$RE" | tr -d ' ')"

# ------------------------------------------------------------------ scanning
HITS=0
report() {  # report <location> <fixed count> <regex count|->
  if [ "$2" != 0 ] || { [ "$3" != "-" ] && [ "$3" != 0 ]; }; then
    printf 'HIT  %-28s fixed=%s regex=%s\n' "$1" "$2" "$3"
    HITS=1
  else
    printf 'ok   %-28s fixed=%s regex=%s\n' "$1" "$2" "$3"
  fi
}

count_stream() {  # count_stream <-F|-E> <pattern file> < data: matching lines
  local n
  n="$(grep -a "$1" -c -f "$2" || true)"
  printf '%s' "${n:-0}"
}

files_of() {  # files_of <dir>: NUL-separated regular files, minus --exclude paths
  local dir="$1" args=() ex
  for ex in "${EXCLUDES[@]}"; do args+=(-path "$ex" -prune -o); done
  find "$dir" "${args[@]}" -type f -print0 2>/dev/null
}

count_tree() {  # count_tree <-F|-E> <pattern file> <dir>: matching lines in all files
  # grep exits 1 for a batch without a match, which xargs turns into 123 (GNU) or 1 (BSD) and
  # pipefail then turned into an abort of the whole scan; a no-match batch is success here.
  # -r: no grep at all for an empty tree (GNU xargs would otherwise run it once, on stdin).
  # A file grep cannot read (2) is reported on stderr and the scan goes on.
  local out rc=0
  # shellcheck disable=SC2016  # the inner sh expands its own positional parameters
  out="$(files_of "$3" | xargs -0 -r sh -c '
    mode=$1 pat=$2; shift 2
    grep -a "$mode" -c -f "$pat" -- "$@" 2>/dev/null
    [ "$?" -le 1 ]' count_tree "$1" "$2")" || rc=$?
  [ "$rc" = 0 ] || printf 'warn: %s: grep could not read some files (xargs rc=%s)\n' "$3" "$rc" >&2
  awk -F: '{ s += $NF } END { printf "%d", s }' <<<"$out"
}

detail_tree() {  # detail_tree <location> <dir> <fixed-only|"">: one `file` line per matching file
  local name="$1" dir="$2" mode="$3"
  files_of "$dir" | python3 -I -c '
import os, pwd, re, sys, datetime as dt
name, pat_file, re_file, fixed_only = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "fixed-only"
pats = [p.encode() for p in open(pat_file, encoding="utf-8").read().splitlines() if p]
exprs = [re.compile(e.encode()) for e in open(re_file, encoding="utf-8").read().splitlines() if e]
classes = [("jwt", exprs[0:1]), ("bot", exprs[1:3]), ("ring", exprs[3:4])]
for path in sys.stdin.buffer.read().split(b"\0"):
    if not path:
        continue
    try:
        with open(path, "rb") as fh:
            lines = fh.read().split(b"\n")
        st = os.stat(path)
    except OSError:
        continue
    fixed = sum(1 for ln in lines if any(p in ln for p in pats))
    per = {} if fixed_only else {c: sum(1 for ln in lines if any(x.search(ln) for x in xs)) for c, xs in classes}
    regex = 0 if fixed_only else sum(1 for ln in lines if any(x.search(ln) for x in exprs))
    if not fixed and not regex:
        continue
    try:
        owner = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        owner = str(st.st_uid)
    mtime = dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rx = "-" if fixed_only else str(regex)
    extra = "" if fixed_only else " jwt=%d bot=%d ring=%d" % (per["jwt"], per["bot"], per["ring"])
    print("file %s path=%s owner=%s size=%d mtime=%s fixed=%d regex=%s%s"
          % (name, os.fsdecode(path), owner, st.st_size, mtime, fixed, rx, extra))
' "$name" "$PAT" "$RE" "$mode"
}

scan_tree() {  # scan_tree <location> <dir|-> [fixed-only]
  local name="$1" dir="$2"
  if [ "$dir" = "-" ] || [ -z "$dir" ]; then printf 'skip %-28s (not requested)\n' "$name"; return; fi
  if [ ! -e "$dir" ]; then printf 'skip %-28s (%s absent)\n' "$name" "$dir"; return; fi
  local fixed regex="-" before=$HITS
  fixed="$(count_tree -F "$PAT" "$dir")"
  [ "${3:-}" = "fixed-only" ] || regex="$(count_tree -E "$RE" "$dir")"
  HITS=0
  report "$name" "$fixed" "$regex"
  if [ "$HITS" = 1 ] && [ "$DETAIL" = 1 ]; then detail_tree "$name" "$dir" "${3:-}"; fi
  [ "$before" = 0 ] || HITS=1
}

scan_stream() {  # scan_stream <location> <file holding the captured output>
  report "$1" "$(count_stream -F "$PAT" <"$2")" "$(count_stream -E "$RE" <"$2")"
}

if [ "$HOST" = reflex ]; then
  ids="$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT")"
  : >"$WORK/inspect"; : >"$WORK/history"
  if [ -n "$ids" ]; then
    # shellcheck disable=SC2086
    docker inspect $ids >>"$WORK/inspect" 2>/dev/null || true
    # shellcheck disable=SC2086
    for image in $(docker inspect --format '{{.Image}}' $ids 2>/dev/null | sort -u); do
      docker image inspect "$image" >>"$WORK/inspect" 2>/dev/null || true
      docker history --no-trunc "$image" >>"$WORK/history" 2>/dev/null || true
    done
  fi
  scan_stream docker-inspect "$WORK/inspect"
  scan_stream docker-history "$WORK/history"
  compose logs --no-color >"$WORK/logs" 2>&1 || true
  scan_stream compose-logs "$WORK/logs"
  scan_tree log-dir "$LOG_DIR"
  if [ "$OPT_DIR" != "-" ]; then EXCLUDES+=("${OPT_DIR%/}/secrets"); fi
  scan_tree opt-dir "$OPT_DIR"
else
  if [ -d "$NGINX_LOG_DIR" ]; then
    find "$NGINX_LOG_DIR" -maxdepth 1 -type f -name 'reflex-8471.*.log*' -exec cat {} + \
      >"$WORK/nginx" 2>/dev/null || true
    scan_stream nginx-reflex-8471 "$WORK/nginx"
  else
    printf 'skip %-28s (%s absent)\n' nginx-reflex-8471 "$NGINX_LOG_DIR"
  fi
  scan_tree integrations-log "$INTEGRATIONS_LOG"
  scan_tree n8n-data "${N8N_DATA:--}"
  scan_tree workflow-exports "${REPO_DIR%/}/n8n"
fi
EXCLUDES+=("${SECRETS_DIR%/}")
scan_tree repo "$REPO_DIR" fixed-only
scan_tree tmp "$TMP_DIR"
scan_tree shm "$SHM_DIR"

if [ "$DB" = 1 ]; then
  if ! out="$(compose exec -T reflex-worker reflex security leak-scan-db --since "$SINCE" \
      <"$PAT" 2>/dev/null)"; then
    [ -n "$out" ] || { echo "leak-scan-db failed" >&2; exit 2; }
  fi
  while read -r table n; do
    report "db:$table" "$n" "-"
  done < <(python3 -I -c '
import json, sys
for table, n in json.loads(sys.stdin.read()).items():
    print(table, int(n))' <<<"$out")
fi

if [ "$HITS" = 1 ]; then
  echo "RESULT: leak found (counts above; no value printed)"
  exit 1
fi
echo "RESULT: 0 findings"
