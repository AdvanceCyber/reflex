"""In-container driver for test_hi_install.py (standard library only).

Runs inside ``python:3.10-slim`` as root (Debian: bash, coreutils ``install`` and
``shred``) and prints one JSON object of named checks. It builds a stand-in for
the Wazuh host layout of check P-02.1 (volume directories, the bind-mounted manager
config holding a ``custom-n8n`` block, ``/opt/reflex-ops``), puts a fake
``docker`` (wazuh ids, mounts) and a fake ``infisical`` (ring generated at test
time) on PATH, and runs the shipped ``deploy/wazuh-host/install-integration.sh`` and
``deploy/wazuh-host/render-intake-key.sh`` through their refusal, failure and success
paths. Mounted read-only at /t; never collected by pytest (no ``test_`` prefix).
"""

import hashlib
import json
import os
import secrets
import shutil
import stat
import subprocess

T = "/t"
INSTALL = f"{T}/deploy/wazuh-host/install-integration.sh"
OPS = "/opt/reflex-ops"
FAKE = "/fake"
VOL = "/vol"
CONF = "/root/wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf"
SRC = "/src"
UID = GID = 999

k1, k2 = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
client_secret = secrets.token_urlsafe(24)
N8N_BLOCK = (b"  <integration>\n"
             b"    <name>custom-n8n</name>\n"
             b"    <hook_url>http://n8n:5678/webhook/wazuh-soar</hook_url>\n"
             b"    <level>10</level>\n"
             b"    <alert_format>json</alert_format>\n"
             b"  </integration>\n")
CONF_BYTES = (b"<ossec_config>\n  <global>\n    <jsonout_output>yes</jsonout_output>\n"
              b"  </global>\n\n"
              + N8N_BLOCK +
              b"\n  <integration>\n    <name>slack</name>\n    <level>12</level>\n"
              b"  </integration>\n</ossec_config>\n\n<ossec_config>\n  <localfile>\n"
              b"    <log_format>syslog</log_format>\n  </localfile>\n</ossec_config>\n")
N8N_SHA = hashlib.sha256(N8N_BLOCK).hexdigest()


def write(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data if isinstance(data, bytes) else data.encode())
    os.chmod(path, mode)


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


def mounts(**override):
    m = {"/var/ossec/etc": f"{VOL}/etc", "/var/ossec/integrations": f"{VOL}/integrations",
         "/var/ossec/queue": f"{VOL}/queue", "/var/ossec/logs": f"{VOL}/logs",
         "/wazuh-config-mount/etc/ossec.conf": CONF, "/var/ossec/api/configuration": "/x"}
    m.update(override)
    write(f"{FAKE}/mounts.json",
          json.dumps([{"Type": "volume", "Destination": d, "Source": s} for d, s in m.items()]))


# ---- fake host
for d in ("etc/decoders", "etc/rules", "integrations", "queue", "logs"):
    os.makedirs(f"{VOL}/{d}", exist_ok=True)
write(f"{VOL}/etc/rules/reflex_rules.xml", b"<!-- previous reflex rules -->\n", 0o660)
write(CONF, CONF_BYTES, 0o640)
conf_inode = os.stat(CONF).st_ino
os.makedirs(OPS, mode=0o750, exist_ok=True)
shutil.copy(f"{T}/deploy/common/infisical-access.sh", f"{OPS}/infisical-access.sh")
shutil.copy(f"{T}/deploy/wazuh-host/render-intake-key.sh", f"{OPS}/render-intake-key.sh")
os.chmod(f"{OPS}/render-intake-key.sh", 0o750)
write("/etc/reflex/site.env", "REFLEX_VAULT_URL=https://vault.example.com\n"
      "REFLEX_VAULT_MANAGER_IDENTITY=reflex-manager-deploy\nREFLEX_VAULT_INTAKE_PATH=/reflex/intake\n")
write("/etc/reflex/infisical/reflex-manager-deploy.env",
      "INFISICAL_API_URL=https://vault.example.com\nINFISICAL_PROJECT_ID=project-under-test\n"
      "INFISICAL_UNIVERSAL_AUTH_CLIENT_ID=client-under-test\n"
      f"INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET={client_secret}\n", 0o600)
write(f"{FAKE}/ring", f"v1;active=k2;k2={k2};k1={k1}\n", 0o600)
write(f"{FAKE}/uid", f"{UID}\n")
write(f"{FAKE}/gid", f"{GID}\n")
mounts()
write("/usr/local/bin/infisical", f"""#!/bin/bash
printf '%s\\n' "$*" >> {FAKE}/infisical.argv
[ -e {FAKE}/fail ] && {{ echo "fake infisical: failing" >&2; exit 1; }}
case "$1" in
  login) echo "token-under-test" ;;
  secrets) cat {FAKE}/ring ;;
  *) exit 2 ;;
esac
""", 0o755)
write("/usr/local/bin/docker", f"""#!/bin/bash
case "$1 $2" in
  "exec single-node-wazuh.manager-1")
    [ "$3 $5" = "id wazuh" ] || exit 2
    case "$4" in -u) cat {FAKE}/uid ;; -g) cat {FAKE}/gid ;; *) exit 2 ;; esac ;;
  "inspect --format") [ "$4" = "single-node-wazuh.manager-1" ] && cat {FAKE}/mounts.json ;;
  *) exit 2 ;;
esac
""", 0o755)
shutil.copytree(f"{T}/wazuh", f"{SRC}/wazuh")
# The decoder and rule files are WP-19 deliverables; stand-ins are used until they exist.
for rel, text in (("decoders/reflex_decoders.xml", "<!-- reflex decoders under test -->\n"),
                  ("rules/reflex_rules.xml", "<!-- reflex rules under test -->\n")):
    if not os.path.exists(f"{SRC}/wazuh/{rel}"):
        write(f"{SRC}/wazuh/{rel}", text)

BASE = ["bash", INSTALL, "--n8n-block-sha256", N8N_SHA, "--wazuh-uid", str(UID),
        "--wazuh-gid", str(GID), "--reflex-host", "192.0.2.10",
        "--reflex-agent-name", "reflex-host.example.net", "--source", SRC,
        "--etc-dir", f"{VOL}/etc", "--integrations-dir", f"{VOL}/integrations",
        "--queue-dir", f"{VOL}/queue", "--logs-dir", f"{VOL}/logs"]


def install(*extra, confirm=True):
    args = BASE + (["--confirm-manager-change"] if confirm else []) + list(extra)
    p = subprocess.run(args, capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout, p.stderr


def nothing_written():
    return (read(CONF) == CONF_BYTES
            and not [f for f in os.listdir(os.path.dirname(CONF)) if ".bak-reflex-" in f]
            and not os.listdir(f"{VOL}/integrations")
            and not os.path.exists(f"{VOL}/queue/reflex"))


def owner_mode(path):
    st = os.stat(path)
    return st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)


checks = {}
outputs = []

rc, out, err = install(confirm=False)
outputs += [out, err]
checks["refuses_without_confirmation"] = (rc == 1 and "--confirm-manager-change" in err
                                          and nothing_written()
                                          and not os.path.exists(f"{OPS}/wazuh-gid"))

rc, out, err = install("--n8n-block-sha256", "0" * 64)
outputs += [out, err]
checks["refuses_n8n_hash_mismatch"] = rc == 1 and "AT-009 baseline" in err and nothing_written()

mounts(**{"/var/ossec/queue": "/var/lib/docker/overlay2/writable-layer"})
rc, out, err = install()
outputs += [out, err]
checks["refuses_mount_mismatch"] = rc == 1 and "persistent mount" in err and nothing_written()
mounts()

rc, out, err = install("--wazuh-uid", "1000")
outputs += [out, err]
checks["refuses_uid_mismatch"] = rc == 1 and "not 1000" in err and nothing_written()

write(f"{FAKE}/fail", "")
rc, out, err = install()
outputs += [out, err]
os.unlink(f"{FAKE}/fail")
checks["render_failure_stops_before_manager_files"] = (
    rc == 1 and read(CONF) == CONF_BYTES and not os.listdir(f"{VOL}/integrations")
    and not os.path.exists(f"{VOL}/etc/reflex/intake.key"))

rc, out, err = install()
outputs += [out, err]
after = read(CONF)
lines = after.splitlines(keepends=True)
n8n_at = after.find(N8N_BLOCK)
expected_block = (b"  <integration>\n    <name>custom-reflex</name>\n    <level>10</level>\n"
                  b"    <alert_format>json</alert_format>\n  </integration>\n")
backups = sorted(f for f in os.listdir(os.path.dirname(CONF)) if ".bak-reflex-" in f)
rule_backups = [f for f in os.listdir(f"{VOL}/etc/rules") if ".bak-reflex-" in f]
checks["install_exit_0"] = rc == 0
checks["n8n_block_bytes_unchanged"] = (after.count(N8N_BLOCK) == 1
                                       and hashlib.sha256(N8N_BLOCK).hexdigest() == N8N_SHA)
checks["reflex_block_right_after_n8n"] = (
    after[n8n_at + len(N8N_BLOCK):].startswith(expected_block)
    and after == CONF_BYTES.replace(N8N_BLOCK, N8N_BLOCK + expected_block))
checks["conf_inode_unchanged"] = os.stat(CONF).st_ino == conf_inode
checks["conf_backup_is_original"] = (
    len(backups) == 1 and read(f"{os.path.dirname(CONF)}/{backups[0]}") == CONF_BYTES)
checks["existing_rules_backed_up"] = len(rule_backups) == 1
checks["wrapper_and_script"] = (
    all(owner_mode(f"{VOL}/integrations/{f}") == (0, GID, 0o750)
        for f in ("custom-reflex", "custom-reflex.py"))
    and read(f"{VOL}/integrations/custom-reflex") == read(f"{T}/wazuh/integrations/custom-reflex")
    and read(f"{VOL}/integrations/custom-reflex.py") == read(
        f"{T}/wazuh/integrations/custom-reflex.py").replace(
        b'URL_HOST = "REFLEX_INTAKE_HOST"\n', b'URL_HOST = "192.0.2.10"\n'))
checks["queue_dir"] = owner_mode(f"{VOL}/queue/reflex") == (UID, GID, 0o750)
checks["key_dir_and_file"] = (owner_mode(f"{VOL}/etc/reflex") == (0, GID, 0o750)
                              and owner_mode(f"{VOL}/etc/reflex/intake.key") == (0, GID, 0o640))
checks["key_file_is_active_entry_only"] = (read(f"{VOL}/etc/reflex/intake.key")
                                           == f"kid=k2\nkey={k2}\n".encode())
checks["wazuh_gid_file"] = (read(f"{OPS}/wazuh-gid") == b"999\n"
                            and owner_mode(f"{OPS}/wazuh-gid") == (0, 0, 0o640))
checks["decoders_rules"] = all(
    owner_mode(f"{VOL}/etc/{p}") == (UID, GID, 0o660)
    for p in ("decoders/reflex_decoders.xml", "rules/reflex_rules.xml"))
checks["anchor_rule_agent_rendered"] = (
    rb"^\(reflex-host\.example\.net\) " in read(f"{VOL}/etc/rules/reflex_rules.xml")
    and b"reflex\\.example\\.com" not in read(f"{VOL}/etc/rules/reflex_rules.xml"))
checks["kid_only_printed"] = "kid=k2" in out

rc, out, err = install()
outputs += [out, err]
checks["rerun_idempotent"] = (rc == 0 and read(CONF) == after and "already present" in out)

# render-intake-key.sh on its own: refusals and a malformed ring leave the key file unchanged.
key_before = read(f"{VOL}/etc/reflex/intake.key")
render = [f"{OPS}/render-intake-key.sh", f"{VOL}/etc/reflex"]
write(f"{OPS}/wazuh-gid", "wazuh\n", 0o640)
p1 = subprocess.run(render, capture_output=True, text=True)
os.unlink(f"{OPS}/wazuh-gid")
p2 = subprocess.run(render, capture_output=True, text=True)
write(f"{OPS}/wazuh-gid", "999\n", 0o640)
write(f"{FAKE}/ring", f"v1;active=k3;k2={k2}\n", 0o600)
p3 = subprocess.run(render, capture_output=True, text=True)
write(f"{FAKE}/ring", "v1;active=k2;k2=short\n", 0o600)
p4 = subprocess.run(render, capture_output=True, text=True)
outputs += [p.stdout + p.stderr for p in (p1, p2, p3, p4)]
checks["render_refuses_non_decimal_gid"] = p1.returncode == 1 and "decimal gid" in p1.stderr
checks["render_refuses_missing_gid"] = p2.returncode == 1 and "missing" in p2.stderr
checks["render_rejects_inactive_kid"] = p3.returncode != 0 and "active kid not in ring" in p3.stderr
checks["render_rejects_malformed_ring"] = p4.returncode != 0 and "ring malformed" in p4.stderr
checks["key_file_unchanged_on_failure"] = read(f"{VOL}/etc/reflex/intake.key") == key_before
checks["no_shm_leftovers"] = not [f for f in os.listdir("/dev/shm") if f.startswith("reflex-")]
argv_log = read(f"{FAKE}/infisical.argv").decode()
checks["secret_never_in_infisical_argv"] = client_secret not in argv_log
checks["vault_domain_on_every_call"] = all("--domain https://vault.example.com" in line
                                           for line in argv_log.splitlines())
joined = "".join(outputs)
checks["no_key_or_secret_printed"] = all(s not in joined for s in (k1, k2, client_secret))
print(json.dumps(checks))
