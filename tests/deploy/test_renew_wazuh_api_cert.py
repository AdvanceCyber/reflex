"""scripts/wazuh-host/renew-wazuh-api-cert.sh against a throwaway local Wazuh 4.14.11 manager (WP-18, P-10).

[REQ-N8N-005, REQ-SEC-002, REQ-CISO-025]

The script is operator-run on the Wazuh host and is never run there by the build. Here it runs
unmodified against a local manager container (same image digest as the Wazuh host's 4.14.11
preflight spikes): the dry run changes nothing; --confirm installs a certificate for
wazuh.manager that verifies against the emitted CA, restarts only wazuh-apid (every
other daemon keeps its pid, the container is not restarted) and keeps owner and
mode; a failed check rolls back to the old certificate.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

import deploy_support
import pytest
from deploy_support import ROOT

pytestmark = [pytest.mark.wp18]

docker_required = deploy_support.docker_required

SCRIPT = ROOT / "scripts" / "wazuh-host" / "renew-wazuh-api-cert.sh"
MANAGER_IMAGE = ("wazuh/wazuh-manager:4.14.11@sha256:"
                 "5294323d7623bc9e20a80f89332a9c8553e21e99fb31a69a91377fa2dec013d2")
SSL_DIR = "/var/ossec/api/configuration/ssl"


def _openssl() -> str:
    for cand in (os.environ.get("OPENSSL"), "/opt/homebrew/opt/openssl@3/bin/openssl",
                 "/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", shutil.which("openssl")):
        if cand and Path(cand).exists():
            out = subprocess.run([cand, "version"], capture_output=True, text=True).stdout
            if out.startswith(("OpenSSL 1.1.1", "OpenSSL 3", "OpenSSL 4")):
                return cand
    pytest.skip("no OpenSSL 1.1.1+ on this machine")


def _sh(container: str, script: str) -> str:
    return subprocess.run(["docker", "exec", container, "sh", "-c", script], check=True,
                          capture_output=True, text=True, timeout=60).stdout.strip()


def _served_fp(container: str) -> str:
    return _sh(container, "openssl s_client -connect 127.0.0.1:55000 </dev/null 2>/dev/null "
                          "| openssl x509 -noout -fingerprint -sha256 | sed 's/^.*=//'")


def _pids(container: str) -> list[tuple[str, str]]:
    """(daemon, pid file) for every pid file, sorted; the API has several workers."""
    out = _sh(container, "cd /var/ossec/var/run && ls *.pid")
    return sorted((f.rsplit("-", 1)[0], f) for f in out.split())


@pytest.fixture(scope="module")
def manager(docker_required: None):
    name = f"reflex-renew-{uuid.uuid4().hex[:8]}"
    subprocess.run(["docker", "run", "-d", "--name", name, "--network", "bridge",
                    MANAGER_IMAGE], check=True, capture_output=True, timeout=900)
    try:
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            probe = subprocess.run(
                ["docker", "exec", name, "sh", "-c",
                 "ls /var/ossec/var/run/wazuh-apid-*.pid >/dev/null 2>&1 && curl -sk -o /dev/null"
                 " -w '%{http_code}' https://127.0.0.1:55000/"],
                capture_output=True, text=True, timeout=30)
            if probe.stdout.strip() == "401":
                break
            time.sleep(3)
        else:
            pytest.fail("local manager API did not come up")
        stable, last = 0, None
        while stable < 3 and time.monotonic() < deadline:  # every daemon started and settled
            time.sleep(3)
            now = _pids(name)
            stable = stable + 1 if now == last else 0
            last = now
        yield name
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=120)


def _run(manager: str, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(SCRIPT), "--container", manager, *args],
                          capture_output=True, text=True, timeout=600, check=False,
                          env={**os.environ, "OPENSSL": _openssl(), **(env or {})})


def _started_at(container: str) -> str:
    return subprocess.run(["docker", "inspect", "-f", "{{.State.StartedAt}}", container],
                          check=True, capture_output=True, text=True).stdout.strip()


def test_dry_run_changes_nothing(manager):
    before = (_served_fp(manager), _pids(manager), _sh(manager, f"ls {SSL_DIR}"))
    out = Path(tempfile.mkdtemp()) / "out"
    proc = _run(manager, "--out", str(out))
    assert proc.returncode == 0, proc.stderr
    assert "dry run: nothing changed" in proc.stderr
    assert f"API certificate:  {SSL_DIR}/server.crt" in proc.stderr
    assert not out.exists()
    assert (_served_fp(manager), _pids(manager), _sh(manager, f"ls {SSL_DIR}")) == before


def test_confirm_installs_a_wazuh_manager_certificate_and_restarts_only_the_api(manager,
                                                                                tmp_path):
    started = _started_at(manager)
    old_fp = _served_fp(manager)
    pids_before = _pids(manager)
    owner_mode = _sh(manager, f"stat -c '%U:%G %a' {SSL_DIR}/server.crt {SSL_DIR}/server.key")
    out = tmp_path / "out"
    proc = _run(manager, "--out", str(out), "--days", "30", "--confirm")
    assert proc.returncode == 0, proc.stderr
    assert "verifies against the new CA and answers 401" in proc.stderr

    assert sorted(p.name for p in out.iterdir()) == ["old-server.crt", "record.txt", "server.crt",
                                                     "wazuh-api-ca.pem"]
    assert (out.stat().st_mode & 0o777) == 0o700
    for p in out.iterdir():
        assert "PRIVATE KEY" not in p.read_text(encoding="utf-8")
    record = (out / "record.txt").read_text(encoding="utf-8")
    new_fp = next(ln.split(": ", 1)[1] for ln in record.splitlines()
                  if ln.startswith("new_sha256: "))
    assert new_fp != old_fp
    assert _served_fp(manager) == new_fp
    assert "DNS:wazuh.manager, DNS:localhost, IP Address:127.0.0.1" in record

    # curl in the manager: chain to the emitted CA and name wazuh.manager, on the live API.
    code = subprocess.run(
        ["docker", "exec", "-i", manager, "sh", "-c",
         "f=$(mktemp); cat > $f; curl -s -o /dev/null -w '%{http_code}' --cacert $f "
         "--resolve wazuh.manager:55000:127.0.0.1 https://wazuh.manager:55000/"],
        input=(out / "wazuh-api-ca.pem").read_text(), capture_output=True, text=True,
        check=True).stdout
    assert code == "401"
    wrong_name = subprocess.run(
        ["docker", "exec", "-i", manager, "sh", "-c",
         "f=$(mktemp); cat > $f; curl -s -o /dev/null -w '%{http_code}' --cacert $f "
         "--resolve wazuh.example:55000:127.0.0.1 https://wazuh.example:55000/"],
        input=(out / "wazuh-api-ca.pem").read_text(), capture_output=True, text=True)
    assert wrong_name.stdout != "401"

    assert _started_at(manager) == started  # no container restart
    pids_after = _pids(manager)
    assert [d for d, _ in pids_after] == [d for d, _ in pids_before]  # same daemons and workers
    api_before = {f for d, f in pids_before if d.startswith("wazuh-apid")}
    api_after = {f for d, f in pids_after if d.startswith("wazuh-apid")}
    assert api_before and not (api_before & api_after)  # the API and its workers restarted
    assert [p for p in pids_after if not p[0].startswith("wazuh-apid")] == \
        [p for p in pids_before if not p[0].startswith("wazuh-apid")]  # nothing else did
    ps = _sh(manager, "ps -eo pid,args | grep [w]azuh_apid.py | awk '{print $1}'").split()
    assert sorted(ps) == sorted(f.rsplit("-", 1)[1][:-4] for f in api_after)
    assert _sh(manager, f"stat -c '%U:%G %a' {SSL_DIR}/server.crt {SSL_DIR}/server.key") \
        == owner_mode
    backups = _sh(manager, f"ls {SSL_DIR}").split()
    assert sum(b.startswith("server.crt.reflex-bak-") for b in backups) == 1
    assert sum(b.startswith("server.key.reflex-bak-") for b in backups) == 1
    assert not any(b.endswith(".reflex-new") for b in backups)


def test_a_failed_check_rolls_back_to_the_previous_certificate(manager, tmp_path):
    time.sleep(1.1)  # distinct UTC timestamp for this run's backups
    before = _served_fp(manager)
    proc = _run(manager, "--out", str(tmp_path / "out"), "--days", "30", "--confirm",
                env={"REFLEX_RENEW_TEST_FAIL_CHECK": "1"})
    assert proc.returncode == 1
    assert "previous certificate is served again" in proc.stderr
    assert "rolled back" in proc.stderr
    assert _served_fp(manager) == before
    code = _sh(manager, "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:55000/")
    assert code == "401"


def test_refusals(manager, tmp_path):
    existing = tmp_path / "exists"
    existing.mkdir()
    proc = _run(manager, "--out", str(existing), "--confirm")
    assert proc.returncode == 1 and "already exists" in proc.stderr
    for args in (["--days", "0"], ["--days", "826"], ["--out", "relative"],
                 ["--container", "bad name"]):
        proc = _run(manager, *args)
        assert proc.returncode == 1, args
    proc = subprocess.run(["bash", str(SCRIPT), "--container", "reflex-no-such-container"],
                          capture_output=True, text=True, check=False,
                          env={**os.environ, "OPENSSL": _openssl()})
    assert proc.returncode == 1 and "is not running" in proc.stderr
    proc = subprocess.run(["bash", str(SCRIPT), "--bogus"], capture_output=True, text=True,
                          check=False)
    assert proc.returncode == 64
