#!/bin/bash
# Test driver for deploy/reflex-host/render-secrets.sh, run as root inside a throwaway
# container of the production Python base image (tests/deploy/test_render_secrets.py).
#
# Mounts: /repo (repository, ro), /scenario (ro: cred/*.env, values/, site.env, reflex.env, optional
# waivers.json, optional pre/ tree of already-rendered files), /support (ro:
# this script and bin/infisical), /out (rw: results).
# Arguments: one render invocation per argument, e.g. "deploy" "runtime" or
# "restore-key /dev/shm/rt". Runs them in order, stopping at the first failure,
# then writes /out/state.json (owners, modes and contents of everything under
# /opt/reflex/secrets, the restore key, and what is left in /dev/shm).
set -euo pipefail
mkdir -p /checkout
cp -a /repo/deploy /repo/security /checkout/
if [ -f /scenario/waivers.json ]; then cp /scenario/waivers.json /checkout/security/waivers.json; fi
install -d -m 0750 /opt/reflex/bin
install -m 0750 /checkout/deploy/common/infisical-access.sh /checkout/deploy/reflex-host/validate-secrets.py \
  /checkout/deploy/reflex-host/scram-verifier.py /opt/reflex/bin/
install -d -m 0700 /etc/reflex/infisical
install -m 0640 /scenario/site.env /etc/reflex/site.env            # site settings (site.env.example)
install -d -m 0750 /opt/reflex
install -m 0640 /scenario/reflex.env /opt/reflex/reflex.env        # REFLEX_TELEGRAM_BOT_ID for validate-secrets.py
for f in /scenario/cred/*.env; do install -m 0600 "$f" /etc/reflex/infisical/; done
if [ -d /scenario/pre ]; then
  install -d -m 0750 /opt/reflex/secrets
  cp -a /scenario/pre/. /opt/reflex/secrets/
fi
: > /out/calls.jsonl
n=0
for inv in "$@"; do
  n=$((n + 1))
  read -r -a words <<< "$inv"
  if [ "${words[0]}" = restore-key ] && [ "${#words[@]}" -ge 2 ]; then
    case "${words[1]}" in /dev/shm/*) install -d -m 0700 "${words[1]}" ;; esac
  fi
  rc=0
  /checkout/deploy/reflex-host/render-secrets.sh "${words[@]}" > "/out/$n.stdout" 2> "/out/$n.stderr" || rc=$?
  echo "$rc" > "/out/$n.rc"
  [ "$rc" -eq 0 ] || break
done
python3 -I - <<'PY'
import base64, json, os, stat
from pathlib import Path

def entry(p: Path) -> dict:
    st = p.lstat()
    d = {"uid": st.st_uid, "gid": st.st_gid, "mode": oct(stat.S_IMODE(st.st_mode)),
         "type": "dir" if stat.S_ISDIR(st.st_mode) else "file" if stat.S_ISREG(st.st_mode) else "other"}
    if d["type"] == "file":
        d["content"] = base64.b64encode(p.read_bytes()).decode()
    return d

state = {"secrets": {}, "shm": sorted(os.listdir("/dev/shm")), "restore": {}}
root = Path("/opt/reflex/secrets")
if root.exists():
    state["secrets"]["."] = entry(root)
    for p in sorted(root.rglob("*")):
        state["secrets"][str(p.relative_to(root))] = entry(p)
rt = Path("/dev/shm/rt")
if rt.exists():
    state["restore"] = {str(p.relative_to(rt)): entry(p) for p in rt.rglob("*")}
Path("/out/state.json").write_text(json.dumps(state, indent=1))
PY
