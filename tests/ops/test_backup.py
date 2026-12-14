"""``reflex-backup`` and the restore-test logic (spec 12.3; QA 6.2 RT-02, RT-04, RT-05, RT-07,
ADV-IF-07; AT-026 ``--run-once`` cases) [REQ-OPS-004, REQ-OPS-005, REQ-CISO-037].

``pg_dump`` 16 runs from the production ``postgres`` image digest in a
throwaway container (the workstation has no PostgreSQL 16 client); ``age`` and
``age-keygen`` are the host binaries, with a key pair generated per test. The
restore half follows ``scripts/ops/restore-test.sh``: decrypt, a throwaway
``postgres@<digest>`` container, ``migrations/bootstrap.sql`` for the roles,
``pg_restore --no-owner --role=reflex_owner``, then ``verify`` against the
restored database, which must be ok with ``head_seq ≥`` the status file's
``ledger_head_seq``.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import time
from pathlib import Path

import psycopg
import pytest

from conftest import ROOT, postgres_image
from reflex.backup.main import BackupService, is_due, main, prune, read_status
from reflex.config import load_runtime_paths, load_settings
from reflex.constants import AGE_HEADER, TENANT_ZERO_ID
from reflex.ledger.append import append_events
from reflex.ledger.events import Event
from reflex.ledger.verify import verify_chain

AGE = shutil.which("age")
AGE_KEYGEN = shutil.which("age-keygen")
DOCKER = shutil.which("docker")
pytestmark = pytest.mark.skipif(not (AGE and AGE_KEYGEN and DOCKER),
                                reason="needs age, age-keygen and docker")

PG_DUMP_WRAPPER = """#!/usr/bin/env bash
# Test stand-in for the image's pg_dump 16: the production postgres image in a
# throwaway container, reaching the test database through the Docker host.
set -euo pipefail
args=()
for a in "$@"; do
  case "$a" in
    --dbname=*)
      a="${a/@localhost:/@host.docker.internal:}"
      a="${a/@127.0.0.1:/@host.docker.internal:}" ;;
  esac
  args+=("$a")
done
PGPASSWORD="$(cut -d: -f5- "$PGPASSFILE")"
export PGPASSWORD
exec docker run --rm -i -e PGPASSWORD --add-host host.docker.internal:host-gateway \\
  "@PG_IMAGE@" pg_dump "${args[@]}"
"""


@pytest.fixture
def backup_env(db, tmp_path: Path) -> dict[str, str]:
    key = tmp_path / "age.key"
    subprocess.run([AGE_KEYGEN, "-o", str(key)], check=True, capture_output=True)
    recipient = subprocess.run([AGE_KEYGEN, "-y", str(key)], check=True, capture_output=True,
                               text=True).stdout
    (tmp_path / "recipient.txt").write_text(recipient, encoding="ascii")
    wrapper = tmp_path / "pg_dump"
    wrapper.write_text(PG_DUMP_WRAPPER.replace("@PG_IMAGE@", postgres_image()), encoding="utf-8")
    wrapper.chmod(0o755)
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "db_app_password").write_text(db.cluster.app_password + "\n")
    (secrets_dir / "db_app_password").chmod(0o600)
    for name in ("status", "backups"):
        (tmp_path / name).mkdir()
    env = db.cluster.environ(db.name)
    env.update({
        "REFLEX_SECRETS_DIR": str(secrets_dir),
        "REFLEX_BACKUP_DIR": str(tmp_path / "backups"),
        "REFLEX_BACKUP_STATUS_DIR": str(tmp_path / "status"),
        "REFLEX_BACKUP_RECIPIENT_FILE": str(tmp_path / "recipient.txt"),
        "REFLEX_HEARTBEAT_FILE": str(tmp_path / "heartbeat"),
        "REFLEX_PG_DUMP": str(wrapper),
        "REFLEX_AGE": AGE,
        "AGE_KEY_FILE": str(key),
    })
    return env


def _service(env: dict[str, str], clock=None) -> BackupService:
    kwargs = {} if clock is None else {"clock": clock}
    return BackupService(load_settings(env), load_runtime_paths(env),
                         password=Path(env["REFLEX_SECRETS_DIR"], "db_app_password")
                         .read_text().strip(), **kwargs)


def _seed(db, n: int) -> None:
    with db.connect("app") as conn, conn.transaction():
        append_events(conn, [Event(event_type="config_changed", tenant_id=TENANT_ZERO_ID,
                                   actor_type="cli", actor_id="cli:test",
                                   payload={"setting": "s", "old": str(i), "new": str(i + 1),
                                            "note": "backup test"}) for i in range(n)])


def _decrypt(env: dict[str, str], path: Path, out: Path) -> subprocess.CompletedProcess:
    with open(out, "wb") as fh:
        return subprocess.run([AGE, "-d", "-i", env["AGE_KEY_FILE"], str(path)], stdout=fh,
                              stderr=subprocess.PIPE, check=False)


def test_run_once_writes_an_encrypted_dump_and_status(db, backup_env, monkeypatch):
    _seed(db, 4)
    status = _service(backup_env).run_once()
    assert status["ok"] is True, status["error"]
    path = Path(status["file"])
    assert path.parent == Path(backup_env["REFLEX_BACKUP_DIR"])
    assert path.name.startswith("reflex-") and path.name.endswith(".dump.age")
    data = path.read_bytes()
    assert data.startswith(AGE_HEADER)  # REQ-CISO-037
    assert status["bytes"] == len(data)
    assert status["sha256"] == hashlib.sha256(data).hexdigest()
    assert status["ledger_head_seq"] == 4
    assert status["last_started_on"] is None  # --run-once leaves the schedule alone
    assert list(path.parent.glob("*.part")) == []
    assert read_status(Path(backup_env["REFLEX_BACKUP_STATUS_DIR"])) == status
    plain = path.with_suffix(".plain")
    assert _decrypt(backup_env, path, plain).returncode == 0
    assert plain.read_bytes().startswith(b"PGDMP")  # pg_dump custom format


def test_run_once_failure_on_an_unwritable_directory(db, backup_env, tmp_path, monkeypatch):
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o500)
    for key, value in backup_env.items():
        monkeypatch.setenv(key, value)
    try:
        assert main(["--run-once", "--out-dir", str(ro)]) == 1
    finally:
        ro.chmod(0o700)
    status = read_status(Path(backup_env["REFLEX_BACKUP_STATUS_DIR"]))
    assert status["ok"] is False and "cannot create" in status["error"]
    assert status["file"] is None and list(ro.iterdir()) == []
    # A second --run-once with no --out-dir restores ok:true (AT-026).
    assert main(["--run-once"]) == 0
    assert read_status(Path(backup_env["REFLEX_BACKUP_STATUS_DIR"]))["ok"] is True


def test_dump_failure_is_recorded_without_the_password(db, backup_env):
    env = dict(backup_env)
    env["REFLEX_DB_NAME"] = "no_such_database"
    status = _service(env).run_once()
    assert status["ok"] is False
    assert db.cluster.app_password not in json.dumps(status)


def test_scheduled_run_due_once_per_day(db, backup_env):
    at = dt.datetime(2026, 12, 13, 2, 31, tzinfo=dt.UTC)
    assert not is_due(at.replace(hour=2, minute=29), {})
    assert is_due(at, {"last_started_on": "2026-12-12"})
    service = _service(backup_env, clock=lambda: at)
    status = service.run_once(scheduled=True)
    assert status["ok"] is True and status["last_started_on"] == "2026-12-13"
    assert not is_due(at, read_status(Path(backup_env["REFLEX_BACKUP_STATUS_DIR"])))


def test_retention_keeps_14_days_and_never_the_newest(tmp_path):
    now = dt.datetime(2026, 12, 31, 2, 30, tzinfo=dt.UTC)
    names = []
    for days in (30, 15, 14, 1):
        stamp = (now - dt.timedelta(days=days)).strftime("%Y%m%dT%H%M%SZ")
        names.append(f"reflex-{stamp}.dump.age")
        (tmp_path / names[-1]).write_bytes(AGE_HEADER)
    (tmp_path / "unrelated.txt").write_text("x")
    removed = prune(tmp_path, now)
    assert sorted(removed) == sorted(names[:2])
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(names[2:] + ["unrelated.txt"])
    # Everything old, the newest stays.
    only_old = tmp_path / "old"
    only_old.mkdir()
    (only_old / names[0]).write_bytes(AGE_HEADER)
    assert prune(only_old, now) == []


# --------------------------------------------------------------------------
# Restore-test logic (12.3, RT-02, RT-05, RT-07, ADV-IF-07)
# --------------------------------------------------------------------------
class RestoreDb:
    """A throwaway ``postgres@<digest>`` container on a tmpfs data directory."""

    def __init__(self) -> None:
        self.password = secrets.token_urlsafe(24)
        self.cid = subprocess.run(
            [DOCKER, "run", "-d", "--rm", "-e", "POSTGRES_PASSWORD", "-e", "POSTGRES_DB=reflex",
             "-p", "127.0.0.1::5432", "--tmpfs", "/var/lib/postgresql/data",
             postgres_image()], check=True, capture_output=True, text=True,
            env={**os.environ, "POSTGRES_PASSWORD": self.password}).stdout.strip()
        mapping = subprocess.run([DOCKER, "port", self.cid, "5432/tcp"], check=True,
                                 capture_output=True, text=True).stdout.split()[0]
        self.port = int(mapping.rsplit(":", 1)[1])
        deadline = time.monotonic() + 60
        while subprocess.run([DOCKER, "exec", self.cid, "pg_isready", "-U", "postgres",
                              "-d", "reflex", "-h", "127.0.0.1"],
                             capture_output=True).returncode != 0:
            if time.monotonic() > deadline:
                raise RuntimeError("restore database did not start")
            time.sleep(0.5)

    def exec(self, *argv: str, stdin: bytes | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([DOCKER, "exec", "-i", self.cid, *argv], input=stdin,
                              capture_output=True, check=False)

    def restore(self, dump: Path) -> subprocess.CompletedProcess:
        bootstrap = (ROOT / "migrations" / "bootstrap.sql").read_bytes()
        done = self.exec("psql", "-U", "postgres", "-d", "reflex", "-v", "ON_ERROR_STOP=1",
                         "-q", "-f", "-", stdin=bootstrap)
        assert done.returncode == 0, done.stderr
        subprocess.run([DOCKER, "cp", str(dump), f"{self.cid}:/tmp/db.dump"], check=True,
                       capture_output=True)
        # Same as restore-test.sh: reflex_owner may not create schemas, so the
        # dump's SCHEMA entry is left out and everything lands in the bootstrap one.
        done = self.exec("sh", "-c", "pg_restore -l /tmp/db.dump"
                         " | grep -v ' SCHEMA - reflex ' > /tmp/restore.toc")
        assert done.returncode == 0, done.stderr
        return self.exec("pg_restore", "-U", "postgres", "--no-owner", "--role=reflex_owner",
                         "--exit-on-error", "-L", "/tmp/restore.toc", "-d", "reflex",
                         "/tmp/db.dump")

    def verify(self):
        info = (f"host=127.0.0.1 port={self.port} dbname=reflex user=postgres"
                f" password={self.password}")
        with psycopg.connect(info, autocommit=True) as conn:
            return verify_chain(conn)

    def close(self) -> None:
        subprocess.run([DOCKER, "rm", "-f", self.cid], capture_output=True, check=False)


@pytest.fixture
def restore_db():
    target = RestoreDb()
    try:
        yield target
    finally:
        target.close()


def test_restore_of_the_newest_dump_verifies(db, backup_env, restore_db, tmp_path):
    _seed(db, 6)
    status = _service(backup_env).run_once()
    assert status["ok"] is True, status["error"]
    plain = tmp_path / "db.dump"
    assert _decrypt(backup_env, Path(status["file"]), plain).returncode == 0
    restored = restore_db.restore(plain)
    assert restored.returncode == 0, restored.stderr.decode()
    result = restore_db.verify()
    assert result.ok and result.head_seq >= status["ledger_head_seq"] == 6


def test_corrupted_dump_never_reports_ok(db, backup_env, tmp_path):
    _seed(db, 2)
    status = _service(backup_env).run_once()
    copy = tmp_path / "corrupt.dump.age"
    data = bytearray(Path(status["file"]).read_bytes())
    data[len(data) // 2] ^= 0x01
    copy.write_bytes(bytes(data))
    assert _decrypt(backup_env, copy, tmp_path / "corrupt.plain").returncode != 0  # RT-05


def test_restore_of_a_tampered_chain_fails_verify(db, backup_env, restore_db, tmp_path):
    _seed(db, 5)
    with db.connect("super") as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute("UPDATE reflex.ledger SET payload = jsonb_set(payload, '{note}',"
                     " '\"tampered\"') WHERE seq = 3")
    status = _service(backup_env).run_once()
    plain = tmp_path / "db.dump"
    assert _decrypt(backup_env, Path(status["file"]), plain).returncode == 0
    assert restore_db.restore(plain).returncode == 0
    result = restore_db.verify()
    assert result.ok is False and result.first_break_seq == 3  # RT-07, ADV-IF-07


def test_restore_test_script_is_valid_shell():
    script = ROOT / "scripts" / "ops" / "restore-test.sh"
    assert os.access(script, os.X_OK)
    assert subprocess.run(["bash", "-n", str(script)], capture_output=True).returncode == 0
    shellcheck = shutil.which("shellcheck")
    if shellcheck is not None:
        done = subprocess.run([shellcheck, str(script)], capture_output=True, text=True)
        assert done.returncode == 0, done.stdout
