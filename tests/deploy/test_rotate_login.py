"""``reflex-migrate --rotate-login`` and the superuser password change path (spec 11.5).

[REQ-CISO-027, REQ-DATA-006, REQ-SEC-008]

Spec 11.5 asks WP-11 to verify, with the production image, how the PostgreSQL
superuser password is changed after a rotation. ``render-secrets.sh deploy``
overwrites the rendered superuser password, so ``migrate`` can no longer log
in; the path that needs no old password is peer authentication on the local
socket inside ``db`` (``--auth-local=peer``, spec 1.3). This test starts the
production db image (the derived ``reflex-postgres`` of erratum E-02, which
has no gosu) exactly as Compose does (user 999, the same initdb
arguments, password from a file), pipes ``reflex-migrate --rotate-login`` into
``psql`` run in that container, and proves the new superuser and
``reflex_migrate`` passwords log in over TCP (SCRAM) while the old ones fail.
"""

from __future__ import annotations

import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

import deploy_support
import psycopg
import pytest
from deploy_support import ROOT
from conftest import REQUIRED_SITE_ENV

from reflex.crypto import scram
from reflex.migrate.main import rotate_login_sql

# Shared fixtures (deploy_support), bound here so pytest finds them.
docker_required = deploy_support.docker_required
db_image = deploy_support.db_image

pytestmark = [pytest.mark.wp11]


class _Secrets:
    def __init__(self, superuser: str, owner: str) -> None:
        self.db_superuser_password = superuser
        self.db_owner_password = owner
        self.db_app_scram_verifier = scram.verifier(secrets.token_urlsafe(24))


def test_rotate_login_sql_is_verifiers_only():
    su, owner = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    text = rotate_login_sql(_Secrets(su, owner))
    lines = text.splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("ALTER ROLE postgres PASSWORD 'SCRAM-SHA-256$4096:")
    assert lines[1].startswith("ALTER ROLE reflex_migrate PASSWORD 'SCRAM-SHA-256$4096:")
    assert su not in text and owner not in text
    assert scram.matches(su, lines[0].split("'")[1])
    assert scram.matches(owner, lines[1].split("'")[1])


def _secret_dir(tmp_path: Path, superuser: str, owner: str) -> Path:
    d = tmp_path / "secrets"
    d.mkdir()
    (d / "db_superuser_password").write_text(superuser + "\n")
    (d / "db_owner_password").write_text(owner + "\n")
    (d / "db_app_scram_verifier").write_text(scram.verifier(secrets.token_urlsafe(24)) + "\n")
    return d


def _cli(secret_dir: Path) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("REFLEX_")}
    env.update(REQUIRED_SITE_ENV, REFLEX_SECRETS_DIR=str(secret_dir),
               REFLEX_TEST_AGENT_NAME="reflex-test-01")
    return subprocess.run(
        [sys.executable, "-m", "reflex.migrate.main", "--rotate-login"],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def test_cli_prints_sql_on_stdout_and_logs_on_stderr(tmp_path):
    su, owner = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    proc = _cli(_secret_dir(tmp_path, su, owner))
    assert proc.returncode == 0, proc.stderr
    assert [ln.split(" PASSWORD ")[0] for ln in proc.stdout.splitlines()] == [
        "ALTER ROLE postgres",
        "ALTER ROLE reflex_migrate",
    ]
    assert "migrate_rotate_login_emitted" in proc.stderr
    assert su not in proc.stdout + proc.stderr and owner not in proc.stdout + proc.stderr


def test_cli_missing_secret_is_a_config_error(tmp_path):
    d = _secret_dir(tmp_path, secrets.token_urlsafe(24), secrets.token_urlsafe(24))
    (d / "db_owner_password").unlink()
    proc = _cli(d)
    assert proc.returncode == 78
    assert proc.stdout == ""


def _wait_ready(name: str) -> None:
    for _ in range(60):
        ok = subprocess.run(
            [
                "docker",
                "exec",
                name,
                "pg_isready",
                "-U",
                "postgres",
                "-d",
                "reflex",
                "-h",
                "/var/run/postgresql",
            ],
            capture_output=True,
        )
        if ok.returncode == 0:
            # pg_isready also answers during the init-time temporary server: wait for the final one
            logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
            if "PostgreSQL init process complete" in logs.stdout + logs.stderr:
                return
        time.sleep(1)
    raise AssertionError("postgres did not become ready")


def test_superuser_rotation_through_peer_auth_with_the_production_image(db_image, tmp_path):
    old_su, new_su = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    new_owner = secrets.token_urlsafe(24)
    pwfile = tmp_path / "pw"
    pwfile.mkdir()
    (pwfile / "db_superuser_password").write_text(old_su + "\n")
    (pwfile / "db_superuser_password").chmod(0o444)
    name = "reflex-wp11-rotate-" + secrets.token_hex(4)
    subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            name,
            "--user",
            "999:999",
            "-e",
            "POSTGRES_DB=reflex",
            "-e",
            "POSTGRES_USER=postgres",
            "-e",
            "POSTGRES_PASSWORD_FILE=/run/secrets/db_superuser_password",
            "-e",
            "POSTGRES_HOST_AUTH_METHOD=scram-sha-256",
            "-e",
            "POSTGRES_INITDB_ARGS=--auth-local=peer --auth-host=scram-sha-256",
            "--tmpfs",
            "/var/run/postgresql:size=1m,mode=2775,uid=999,gid=999",
            "-v",
            f"{pwfile}:/run/secrets:ro",
            "-p",
            "127.0.0.1::5432",
            db_image,
        ],
        check=True,
        capture_output=True,
        timeout=300,
    )
    try:
        _wait_ready(name)
        port = (
            subprocess.run(
                ["docker", "port", name, "5432/tcp"], capture_output=True, text=True, check=True
            )
            .stdout.split(":")[-1]
            .strip()
        )

        def login(user: str, password: str) -> None:
            psycopg.connect(
                host="127.0.0.1",
                port=port,
                dbname="reflex",
                user=user,
                password=password,
                connect_timeout=5,
            ).close()

        psql = [
            "docker",
            "exec",
            "-i",
            name,
            "psql",
            "-X",
            "-q",
            "-v",
            "ON_ERROR_STOP=1",
            "-h",
            "/var/run/postgresql",
            "-U",
            "postgres",
            "-d",
            "reflex",
        ]
        boot = subprocess.run(
            psql,
            input=(ROOT / "migrations/bootstrap.sql").read_text(),
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert boot.returncode == 0, boot.stderr
        login("postgres", old_su)

        # rotation: new values rendered, then the --rotate-login pipeline (11.5)
        sql_text = _cli(_secret_dir(tmp_path, new_su, new_owner))
        assert sql_text.returncode == 0, sql_text.stderr
        applied = subprocess.run(
            psql, input=sql_text.stdout, capture_output=True, text=True, timeout=60
        )
        assert applied.returncode == 0, applied.stderr
        assert applied.stdout == ""  # -q: nothing echoed

        login("postgres", new_su)
        login("reflex_migrate", new_owner)
        for user, password in (("postgres", old_su), ("reflex_migrate", old_su)):
            with pytest.raises(psycopg.OperationalError):
                login(user, password)
        # peer auth only for the matching OS user: a TCP login without a password fails
        with pytest.raises(psycopg.OperationalError):
            login("postgres", "")
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
