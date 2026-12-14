"""deploy/reflex-host/scram-verifier.py (spec 3.1, 11.3) [REQ-SEC-008, REQ-DATA-006, A-05].

The host-side script must produce verifiers equivalent to
``reflex.crypto.scram`` and accepted by the production PostgreSQL image for the
password exactly as the services read it (one trailing newline stripped).
"""

from __future__ import annotations

import secrets
import subprocess
import sys

import psycopg
import pytest
from deploy_support import H2
from psycopg import sql

from reflex.crypto import scram
from reflex.secretfiles import read_secret

pytestmark = [pytest.mark.wp11]

SCRIPT = H2 / "scram-verifier.py"


def run(stdin: bytes) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT)], input=stdin, capture_output=True, timeout=30
    )


PASSWORDS = [
    secrets.token_urlsafe(32),
    "pässwörd-with-ünïcode-" + secrets.token_hex(4),
    "ｆｕｌｌｗｉｄｔｈ-" + secrets.token_hex(4),  # NFKC changes it
    "tab\tinside-" + secrets.token_hex(4),  # control char: raw bytes (pg_saslprep)
    "a" * 1024,
]


@pytest.mark.parametrize("password", PASSWORDS)
def test_matches_the_application_module(password):
    proc = run(password.encode() + b"\n")
    assert proc.returncode == 0, proc.stderr
    verifier = proc.stdout.decode().strip()
    assert proc.stdout.decode().count("\n") == 1
    assert scram.matches(password, verifier)
    assert not scram.matches(password + "x", verifier)
    assert password.encode() not in proc.stdout + proc.stderr


def test_same_password_string_the_services_read(tmp_path):
    password = secrets.token_urlsafe(24)
    for ending in (b"\n", b"\r\n", b""):
        (tmp_path / "db_app_password").write_bytes(password.encode() + ending)
        as_read = read_secret("db_app_password", tmp_path)
        verifier = run(password.encode() + ending).stdout.decode().strip()
        assert scram.matches(as_read, verifier)


def test_fresh_salt_each_run():
    password = secrets.token_urlsafe(24)
    a, b = run(password.encode()).stdout, run(password.encode()).stdout
    assert a != b
    assert scram.parse_verifier(a.decode().strip())[0] == 4096
    assert len(scram.parse_verifier(a.decode().strip())[1]) == 16


@pytest.mark.parametrize(
    "stdin, why",
    [
        (b"", b"empty"),
        (b"\n", b"empty"),
        (b"one\ntwo\n", b"single line"),
        (b"\xff\xfe", b"not UTF-8"),
        (b"a" * 1025, b"longer than 1024"),
        (b"nul\x00inside", b"single line"),
    ],
)
def test_unusable_input_is_refused(stdin, why):
    proc = run(stdin)
    assert proc.returncode == 1
    assert why in proc.stderr
    assert proc.stdout == b""


def test_arguments_are_a_usage_error():
    proc = subprocess.run([sys.executable, "-I", str(SCRIPT), "password"], capture_output=True)
    assert proc.returncode == 64


def test_postgres_accepts_the_verifier(pg):
    """ALTER ROLE … PASSWORD '<verifier>' then a SCRAM login with the plaintext succeeds."""
    password = "ünïcode-" + secrets.token_urlsafe(20)
    role = "wp11_scram_" + secrets.token_hex(4)
    verifier = run(password.encode() + b"\n").stdout.decode().strip()
    with psycopg.connect(pg.conninfo(), autocommit=True) as conn:
        conn.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                sql.Identifier(role), sql.Literal(verifier)
            )
        )
        try:
            stored = conn.execute(
                "SELECT rolpassword FROM pg_authid WHERE rolname = %s", (role,)
            ).fetchone()[0]
            assert stored == verifier
            with psycopg.connect(
                pg.conninfo(dbname="postgres", user=role, password=password)
            ) as conn2:
                assert conn2.execute("SELECT current_user").fetchone()[0] == role
            with pytest.raises(psycopg.OperationalError):
                psycopg.connect(
                    pg.conninfo(dbname="postgres", user=role, password=password + "x")
                ).close()
        finally:
            conn.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))
