#!/usr/bin/env bash
# Reflex local and CI runner (spec 10.6, 13.2, 14.1) [REQ-SEC-011, REQ-SEC-013, REQ-CISO-029].
#
# Usage: scripts/ci/run-all.sh [--gates-only] [--through <wp>] [--image <ref>]...
#
#   --gates-only    run the 10.6 security gates only, not the pytest L suite
#   --through <wp>  deselect the pytest markers of every WP after <wp> (1..19);
#                   without it every marker runs (WP-19 on, and CI on main)
#   --image <ref>   also run the per-image gates (Trivy scan, Syft SBOM) on a
#                   built image; may be repeated
#
# semgrep, gitleaks, trivy and syft run from their official Docker images,
# pinned by digest in the "#image" lines of requirements/tools.txt; pip-audit
# comes from the hash-locked requirements/tools.txt (installed into a throwaway
# venv when it is not on PATH). A gate whose tool cannot run (no Docker, no
# Python 3.12) is reported as "SKIPPED" locally; when CI=true (GitHub Actions
# sets it) it fails the run.
# Waivers: security/waivers.json (section 10.6); a waiver past `expires` or
# without both sign-off fields is ignored.
# Artefacts (SBOMs, scan reports) go to $REFLEX_CI_ARTIFACTS (default build/ci).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

gates_only=0
through=""
images=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --gates-only) gates_only=1; shift ;;
    --through)
      [ "$#" -ge 2 ] || { echo "run-all: --through needs a WP number" >&2; exit 2; }
      through="$2"; shift 2 ;;
    --image)
      [ "$#" -ge 2 ] || { echo "run-all: --image needs an image reference" >&2; exit 2; }
      images+=("$2"); shift 2 ;;
    -h|--help) sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "run-all: unknown argument: $1" >&2; exit 2 ;;
  esac
done
if [ -n "$through" ] && ! [[ "$through" =~ ^[0-9]{1,2}$ && "$through" -ge 1 && "$through" -le 28 ]]; then
  echo "run-all: --through must be a WP number 1..28" >&2
  exit 2
fi

in_ci=0
[ "${CI:-}" = "true" ] && in_ci=1
artifacts="${REFLEX_CI_ARTIFACTS:-$root/build/ci}"
mkdir -p "$artifacts"
work="$(mktemp -d "${TMPDIR:-/tmp}/reflex-ci.XXXXXX")"
trap 'rm -rf "$work"' EXIT

# Python 3.12 for the lock-integrity venv; the project venv (if any) for pytest.
pick_python() {
  local c
  for c in "${REFLEX_PYTHON:-}" python3.12 python3; do
    [ -n "$c" ] || continue
    if command -v "$c" >/dev/null 2>&1 \
      && "$c" -c 'import sys; sys.exit(0 if sys.version_info[:2] == (3, 12) else 1)' 2>/dev/null; then
      command -v "$c"; return 0
    fi
  done
  return 1
}
py312="$(pick_python || true)"
if [ -x "$root/.venv/bin/python" ]; then test_py="$root/.venv/bin/python"; else test_py="${py312:-python3}"; fi

results=()
failed=0
record() { results+=("$(printf '%-18s %s' "$1" "$2")"); }
pass() { echo "PASS: $1"; record "$1" "PASS"; }
fail() { echo "FAIL: $1${2:+ ($2)}"; record "$1" "FAIL${2:+ ($2)}"; failed=1; }
skip() { echo "SKIPPED: $1 ($2)"; record "$1" "SKIPPED: $2"; }
section() { printf '\n== %s\n' "$1"; }

# A gate whose tool cannot run: skipped locally, a failure in CI.
unavailable() {
  local gate="$1" why="$2"
  if [ "$in_ci" -eq 1 ]; then fail "$gate" "$why (required in CI)"
  else skip "$gate" "$why"; fi
}

# Gate tools from their official images, pinned in requirements/tools.txt
# ("#image <tool> <version> <ref>@sha256:<digest>", checked by check-digests.py).
tool_image() {
  awk -v t="$1" '$1 == "#image" && $2 == t && $4 ~ /@sha256:[0-9a-f]{64}$/ { print $4; exit }' \
    requirements/tools.txt
}
docker_ok=""
need_image() {
  local gate="$1" tool="$2"
  if [ -z "$(tool_image "$tool")" ]; then
    fail "$gate" "no digest-pinned #image line for $tool in requirements/tools.txt"
    return 1
  fi
  if [ -z "$docker_ok" ]; then
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then docker_ok=1; else docker_ok=0; fi
  fi
  [ "$docker_ok" -eq 1 ] && return 0
  unavailable "$gate" "docker not available to run $tool"
  return 1
}
# The repository is mounted read-only at its own path, plus the git common
# directory when it lies outside (a worktree's .git is a pointer file), so
# gitleaks and semgrep see the real history and .gitignore. The container runs
# git as root over files owned by the host user, hence safe.directory.
gitdir="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"
src_mounts=(-v "$root:$root:ro" -w "$root")
case "$gitdir" in
  ""|"$root"/*) ;;
  *) src_mounts+=(-v "$gitdir:$gitdir:ro") ;;
esac
# tool_run <tool> <entrypoint> [docker run options...] -- <tool arguments...>
tool_run() {
  local tool="$1" entry="$2" dargs=()
  shift 2
  while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do dargs+=("$1"); shift; done
  [ "$#" -gt 0 ] && shift
  docker run --rm "${src_mounts[@]}" -v "$work:$work" -v "$artifacts:$artifacts" \
    -e HOME=/tmp -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
    "${dargs[@]+"${dargs[@]}"}" --entrypoint "$entry" "$(tool_image "$tool")" "$@"
}
trivy_cache=(-v reflex-ci-trivy-cache:/trivy-cache)

# ---------------------------------------------------------------- waivers
section "waivers (security/waivers.json)"
if ! python3 -I - "$root/security/waivers.json" "$work" <<'PY'
import datetime as dt
import json
import pathlib
import re
import sys

path, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
# Scanner waivers, plus the test-evidence waivers that share the format
# (spec 10.6, QA G-17, conductor decision D-011).
TOOLS = ("pip-audit", "semgrep", "gitleaks", "trivy", "qa-real-service", "prd-waiver")
FIELDS = ("tool", "id", "reason", "expires", "signed_off_by", "signed_off_on")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
today = dt.datetime.now(dt.timezone.utc).date()

try:
    data = json.loads(path.read_text(encoding="utf-8"))
except (OSError, ValueError) as exc:
    print(f"waivers: {path.name} unreadable: {exc.__class__.__name__}")
    sys.exit(1)
if not isinstance(data, list):
    print("waivers: top level must be a JSON list")
    sys.exit(1)

def parse_date(value):
    if not isinstance(value, str) or not DATE.match(value):
        return None
    try:
        return dt.date.fromisoformat(value)
    except ValueError:
        return None

bad = 0
active = {t: [] for t in TOOLS}
for i, w in enumerate(data):
    if not isinstance(w, dict) or set(w) - set(FIELDS):
        print(f"waivers[{i}]: must be an object with only the fields {', '.join(FIELDS)}")
        bad += 1
        continue
    tool, wid, reason = w.get("tool"), w.get("id"), w.get("reason")
    if tool not in TOOLS or not isinstance(wid, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,200}", wid) \
            or not isinstance(reason, str) or not reason.strip():
        print(f"waivers[{i}]: needs tool in {TOOLS}, a plain id and a reason")
        bad += 1
        continue
    expires = parse_date(w.get("expires"))
    signed_on = parse_date(w.get("signed_off_on"))
    label = f"waivers[{i}] {tool} {wid}"
    if expires is None:
        print(f"{label}: IGNORED (no valid expires date)")
    elif expires < today:
        print(f"{label}: IGNORED (expired {expires})")
    elif w.get("signed_off_by") != "the operator" or signed_on is None:
        print(f"{label}: IGNORED (missing sign-off: signed_off_by \"the operator\" and signed_off_on)")
    elif signed_on > today:
        print(f"{label}: IGNORED (signed_off_on is in the future)")
    else:
        print(f"{label}: active until {expires}")
        active[tool].append(wid)
for tool, ids in active.items():
    (out / f"waive-{tool}.txt").write_text("".join(f"{x}\n" for x in ids), encoding="utf-8")
print(f"waivers: {len(data)} listed, {sum(map(len, active.values()))} active, {bad} malformed")
sys.exit(1 if bad else 0)
PY
then
  fail "waivers" "malformed security/waivers.json"
  for t in pip-audit semgrep gitleaks trivy qa-real-service prd-waiver; do : > "$work/waive-$t.txt"; done
else
  pass "waivers"
fi
waived() { cat "$work/waive-$1.txt" 2>/dev/null || true; }

# ---------------------------------------------------------- lock integrity
section "lock integrity (pip install --no-deps --require-hashes)"
if [ -z "$py312" ]; then
  if [ "$in_ci" -eq 1 ]; then fail "lock-integrity" "python3.12 not found"
  else skip "lock-integrity" "not installed: python3.12"; fi
else
  "$py312" -m venv "$work/lockvenv"
  if "$work/lockvenv/bin/python" -m pip install --quiet --disable-pip-version-check --no-deps \
      --require-hashes -r requirements/runtime.txt -r requirements/dev.txt; then
    pass "lock-integrity"
  else
    fail "lock-integrity"
  fi
fi

# --------------------------------------------------------- dependency audit
section "dependency audit (pip-audit)"
pip_audit=""
if command -v pip-audit >/dev/null 2>&1; then
  pip_audit="$(command -v pip-audit)"
elif [ -n "$py312" ]; then
  # Hash-locked tool install (requirements/tools.txt) into a throwaway venv.
  "$py312" -m venv "$work/toolsvenv"
  if "$work/toolsvenv/bin/python" -m pip install --quiet --disable-pip-version-check \
      --require-hashes -r requirements/tools.txt; then
    pip_audit="$work/toolsvenv/bin/pip-audit"
  else
    fail "pip-audit" "hash-locked install of requirements/tools.txt failed"
  fi
else
  unavailable "pip-audit" "python3.12 not found to install pip-audit"
fi
if [ -n "$pip_audit" ]; then
  args=(--strict -r requirements/runtime.txt)
  while IFS= read -r id; do [ -n "$id" ] && args+=(--ignore-vuln "$id"); done < <(waived pip-audit)
  if "$pip_audit" "${args[@]}"; then pass "pip-audit"; else fail "pip-audit"; fi
fi

# --------------------------------------------------------------------- SAST
section "SAST (semgrep)"
if need_image "semgrep" semgrep; then
  args=(--metrics=off --config p/python --config tests/semgrep/reflex.yml --severity ERROR --error
        --exclude docs)
  while IFS= read -r id; do [ -n "$id" ] && args+=(--exclude-rule "$id"); done < <(waived semgrep)
  # The semgrep image refuses to run without its code volume at /src.
  if tool_run semgrep semgrep -v "$root:/src:ro" -w /src -- "${args[@]}"; then
    pass "semgrep"
  else
    fail "semgrep"
  fi
fi

# ------------------------------------------------------------------ secrets
section "secrets (gitleaks)"
if need_image "gitleaks" gitleaks; then
  waived gitleaks > "$work/gitleaksignore"
  if tool_run gitleaks gitleaks -- detect --redact --no-banner --source "$root" \
      --gitleaks-ignore-path "$work/gitleaksignore"; then
    pass "gitleaks"
  else
    fail "gitleaks"
  fi
fi

# --------------------------------------------------------- IaC configuration
# Dockerfiles and Compose files under deploy/ (spec 10.6; no separate Checkov).
section "IaC configuration (trivy config deploy/)"
if need_image "iac-config" trivy; then
  waived trivy > "$work/trivyignore"
  if tool_run trivy trivy "${trivy_cache[@]}" -- config --quiet --cache-dir /trivy-cache \
      --severity HIGH,CRITICAL --exit-code 1 --ignorefile "$work/trivyignore" "$root/deploy"; then
    pass "iac-config"
  else
    fail "iac-config"
  fi
fi

# ------------------------------------------------------------------ digests
section "image and action pins (check-digests.py)"
if python3 -I scripts/ci/check-digests.py; then pass "digests"; else fail "digests"; fi

# ---------------------------------------------------------------- templates
section "n8n templates (check-templates.sh)"
if scripts/ci/check-templates.sh; then pass "templates"; else fail "templates"; fi

# ---------------------------------------------------------- test files (13.2)
# From WP-19 on (and with no --through): every services/, domain/, crypto/, telegram/ and
# web/routes_* module has a test file.
if [ -z "$through" ] || [ "$through" -ge 19 ]; then
  section "test file per module (check-test-files.py)"
  if python3 -I scripts/ci/check-test-files.py; then pass "test-files"; else fail "test-files"; fi
fi

# -------------------------------------------------------- forbidden strings
# [REQ-TG-010, REQ-TG-016] The patterns are assembled from pieces so that this
# script does not match itself. Exempt: docs/, the conductor planning artefacts
# at the repository root (they quote the requirements), and the test that
# asserts the strings' absence (listed in forbidden_exempt_tests when it exists).
section "forbidden strings"
forbidden=("parse""_mode" "GOVERNANCE""_BOT""_TOKEN" "82400""41082" "telegram""_approval"
           "set""Webhook" "delete""Webhook")
forbidden_exempt_tests=()
pat_args=()
for p in "${forbidden[@]}"; do pat_args+=(-e "$p"); done
hits=0
while IFS= read -r -d '' f; do
  case "$f" in
    docs/*|.conductor/*|BRD-tracker.json|conductor-state.json|conductor-brief.md|\
    "Wazuh detections and n8n playbooks brainstorm and product concept.md") continue ;;
  esac
  for e in "${forbidden_exempt_tests[@]+"${forbidden_exempt_tests[@]}"}"; do
    [ "$f" = "$e" ] && continue 2
  done
  [ -f "$f" ] || continue
  if grep -n -I -F "${pat_args[@]}" -- "$f" | sed "s|^|$f:|"; then hits=1; fi
done < <(git ls-files -z --cached --others --exclude-standard)
if [ "$hits" -eq 0 ]; then pass "forbidden-strings"; else fail "forbidden-strings"; fi

# ------------------------------------------------------------- image gates
section "image scan and SBOM"
if [ "${#images[@]}" -eq 0 ]; then
  skip "image-scan" "no --image given; per-image gates run in CI on the built image"
  skip "sbom" "no --image given"
else
  for img in "${images[@]}"; do
    safe="$(printf '%s' "$img" | tr -c 'A-Za-z0-9._-' '_')"
    if need_image "image-scan" trivy; then
      # A trivy waiver id "image:sha256:<digest>" covers the fixable findings of that one
      # image digest only (e.g. R-002, the pinned n8n); other ids are vulnerability IDs.
      waived trivy | { grep -v '^image:' || true; } > "$work/trivyignore"
      digest_waiver=""
      case "$img" in
        *@sha256:*)
          if grep -qxF "image:sha256:${img##*@sha256:}" "$work/waive-trivy.txt" 2>/dev/null; then
            digest_waiver="image:sha256:${img##*@sha256:}"
          fi ;;
      esac
      rm -f "$artifacts/trivy-$safe.json"
      if tool_run trivy trivy "${trivy_cache[@]}" -v /var/run/docker.sock:/var/run/docker.sock -- \
          image --quiet --cache-dir /trivy-cache --severity HIGH,CRITICAL --ignore-unfixed \
          --exit-code 1 --ignorefile "$work/trivyignore" --format json \
          --output "$artifacts/trivy-$safe.json" "$img"; then
        pass "image-scan $img"
      elif [ -n "$digest_waiver" ] && python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if isinstance(d.get("Results"), list) else 1)' \
          "$artifacts/trivy-$safe.json" 2>/dev/null; then
        # The scan completed (a valid report) and found only findings in a waived digest.
        echo "image-scan $img: findings waived by $digest_waiver (security/waivers.json)"
        pass "image-scan $img (waived: $digest_waiver)"
      else
        fail "image-scan $img" "see $artifacts/trivy-$safe.json"
      fi
      python3 -I - "$artifacts/trivy-$safe.json" <<'PY' || true
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except (OSError, ValueError):
    sys.exit(0)
for res in data.get("Results") or []:
    for v in res.get("Vulnerabilities") or []:
        print(f"  {v.get('Severity')} {v.get('VulnerabilityID')} {v.get('PkgName')} "
              f"{v.get('InstalledVersion')} -> {v.get('FixedVersion')}")
PY
    fi
    if need_image "sbom" syft; then
      # CycloneDX per PRD REQ-CISO-029; SPDX per spec 10.6.
      if tool_run syft /syft -v /var/run/docker.sock:/var/run/docker.sock -- \
          -q "$img" -o "cyclonedx-json=$artifacts/sbom-$safe.cdx.json" \
          -o "spdx-json=$artifacts/sbom-$safe.spdx.json"; then
        pass "sbom $img"
      else
        fail "sbom $img"
      fi
    fi
  done
fi

# ------------------------------------------------------------------- tests
if [ "$gates_only" -eq 0 ]; then
  section "L suite (pytest)"
  markexpr=""
  if [ -n "$through" ] && [ "$through" -lt 19 ]; then
    for ((n = through + 1; n <= 19; n++)); do
      markexpr+="${markexpr:+ and }not wp$(printf '%02d' "$n")"
    done
  fi
  if ! find tests -name 'test_*.py' -print -quit 2>/dev/null | grep -q .; then
    skip "pytest" "no test files yet"
  else
    # Coverage (spec 13.2): reported on every run; the 80 % floor applies only
    # when every marker runs (from WP-19 on, and in CI on main).
    mkdir -p out
    args=(-q -p no:cacheprovider tests/ --cov=src/reflex --cov-report=term-missing
          --cov-report=xml:out/coverage.xml)
    [ -n "$markexpr" ] && args+=(-m "$markexpr")
    { [ -z "$through" ] || [ "$through" -ge 19 ]; } && args+=(--cov-fail-under=80)
    if "$test_py" -m pytest "${args[@]}"; then pass "pytest"; else fail "pytest"; fi
  fi
fi

section "summary"
printf '%s\n' "${results[@]}"
if [ "$failed" -ne 0 ]; then
  echo "run-all: FAILED"
  exit 1
fi
echo "run-all: OK"
