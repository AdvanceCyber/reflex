#!/usr/bin/env bash
# scan-evidence.sh: leak scan of the evidence directory (spec 10.4 "Full scope for AT-020", evidence
# directory bullet; 13.4 at020) [REQ-SEC-009, REQ-RB-008, REQ-CISO-013].
#
#   scan-evidence.sh [--dir DIR] [--extra-patterns FILE|-]
#
# Runs on the workstation. Three scans of DIR (default: docs/evidence of this checkout):
#   1. `gitleaks detect --no-git --redact --source DIR` (findings counted from its JSON report, which
#      --redact keeps value-free; only the rule ID and file path are printed);
#   2. the three 10.4 expressions (JWT, bot token, key ring), `grep -E`;
#   3. the fixed strings read from --extra-patterns (the captured rollback and dispatch tokens that
#      the AT-020 driver pipes in from `reflex security leak-export` on the Reflex host), `grep -F`.
# The extra patterns and the gitleaks report live only in a `mktemp -d` directory (umask 077) that
# is shredded on EXIT; no value is printed. Output: `ok|HIT evidence-<scan> ...` per scan and, for a
# HIT, `file evidence-<scan> path=<relative path> count=<n>`; then `RESULT: ...`.
# Exit 0 when every count is 0, 1 on any finding, 2 when a scan cannot run, 64 on usage.
set -euo pipefail
umask 077

usage() { printf 'scan-evidence.sh: %s\n' "$1" >&2; exit 64; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIR="$ROOT/docs/evidence" EXTRA=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) [ $# -ge 2 ] || usage "--dir needs a value"; DIR="$2"; shift 2 ;;
    --extra-patterns) [ $# -ge 2 ] || usage "--extra-patterns needs a value"; EXTRA="$2"; shift 2 ;;
    *) usage "unknown argument $1" ;;
  esac
done
[ -d "$DIR" ] || usage "evidence directory $DIR is missing"
command -v gitleaks >/dev/null 2>&1 || { echo "scan-evidence.sh: gitleaks is not installed" >&2; exit 2; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/reflex-evscan.XXXXXXXX")"
cleanup() {
  if command -v shred >/dev/null 2>&1; then find "$WORK" -type f -exec shred -u {} + 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
PAT="$WORK/patterns" RE="$WORK/regex"
: >"$PAT"
if [ -n "$EXTRA" ]; then
  if [ "$EXTRA" = "-" ]; then cat >>"$PAT"; else cat -- "$EXTRA" >>"$PAT"; fi
fi
grep -v '^[[:space:]]*$' "$PAT" >"$PAT.n" || true
mv "$PAT.n" "$PAT"
cat >"$RE" <<'RX'
eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}
bot[0-9]+:[A-Za-z0-9_-]{30,}
[0-9]{8,10}:[A-Za-z0-9_-]{35}
v1;active=k[0-9]{1,4}
RX
printf 'patterns: %s extra fixed strings, %s expressions (values not shown)\n' \
  "$(wc -l <"$PAT" | tr -d ' ')" "$(wc -l <"$RE" | tr -d ' ')"

HITS=0
# 1. gitleaks over the directory, no git history (history is the driver's own gitleaks step)
rc=0
gitleaks detect --no-git --redact --no-banner --log-level error --source "$DIR" \
  --report-format json --report-path "$WORK/gitleaks.json" --exit-code 0 >/dev/null 2>"$WORK/gitleaks.err" || rc=$?
[ "$rc" = 0 ] && [ -f "$WORK/gitleaks.json" ] || { echo "scan-evidence.sh: gitleaks failed (rc $rc)" >&2; exit 2; }
gl="$(python3 -I - "$WORK/gitleaks.json" "$DIR" <<'PY'
import json, os, sys
findings = json.load(open(sys.argv[1], encoding="utf-8")) or []
print(len(findings))
for f in findings:
    print("file evidence-gitleaks path=%s rule=%s line=%s" % (
        os.path.relpath(f.get("File", "?"), sys.argv[2]), f.get("RuleID", "?"), f.get("StartLine", "?")))
PY
)"
n="$(printf '%s\n' "$gl" | head -n 1)"
if [ "$n" = 0 ]; then printf 'ok   %-28s findings=0\n' evidence-gitleaks
else printf 'HIT  %-28s findings=%s\n' evidence-gitleaks "$n"; printf '%s\n' "$gl" | tail -n +2; HITS=1; fi

# 2 and 3. expressions and extra fixed strings, per file
scan() {  # scan <name> <-E|-F> <pattern file>
  local name=$1 mode=$2 pf=$3 out total
  if [ ! -s "$pf" ]; then printf 'skip %-28s (no patterns)\n' "$name"; return; fi
  out="$(cd "$DIR" && grep -a -r -c "$mode" -f "$pf" . 2>/dev/null | grep -v ':0$' || true)"
  total="$(printf '%s\n' "$out" | awk -F: 'NF { s += $NF } END { printf "%d", s }')"
  if [ "$total" = 0 ]; then printf 'ok   %-28s count=0\n' "$name"; return; fi
  printf 'HIT  %-28s count=%s\n' "$name" "$total"
  printf '%s\n' "$out" | awk -F: -v n="$name" 'NF { c = $NF; sub(/:[0-9]+$/, ""); sub(/^\.\//, ""); printf "file %s path=%s count=%s\n", n, $0, c }'
  HITS=1
}
scan evidence-expressions -E "$RE"
scan evidence-tokens -F "$PAT"

if [ "$HITS" = 1 ]; then echo "RESULT: leak found (counts above; no value printed)"; exit 1; fi
echo "RESULT: 0 findings"
