"""deploy/reflex-host/validate-secrets.py (spec 5.3.1, 10.6, 11.2, 11.3).

[REQ-OPS-006, REQ-SEC-004, REQ-SEC-008, REQ-CISO-012]

Runs the installed-script form (``python3 -I validate-secrets.py …``) on
generated values: ring grammar, single keys, passwords, the Telegram bot ID, the
optional-key sentinel, the exact 11.2 allocation per mode, and the
enrichment-waiver refusal. No message may contain a value.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from deploy_support import H2

pytestmark = [pytest.mark.wp11, pytest.mark.at("AT-021")]

SCRIPT = H2 / "validate-secrets.py"


# validate-secrets.py reads the expected bot ID from the installed reflex.env (REFLEX_ENV).
_REFLEX_ENV = Path(tempfile.mkdtemp(prefix="reflex-validate-")) / "reflex.env"
_REFLEX_ENV.write_text("REFLEX_TELEGRAM_BOT_ID=1000000001\n", encoding="utf-8")


def run(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), *args], capture_output=True, text=True, timeout=30,
        env={**os.environ, "REFLEX_ENV": str(_REFLEX_ENV), **(env or {})},
    )


def key() -> str:
    return secrets.token_urlsafe(32)


def ring(n: int = 2) -> str:
    entries = ";".join(f"k{i}={key()}" for i in range(n, 0, -1))
    return f"v1;active=k{n};{entries}"


def runtime_dir(tmp_path: Path, **override: str) -> Path:
    values = {
        "REFLEX_DB_PASSWORD": secrets.token_urlsafe(24),
        "REFLEX_SESSION_SECRET": key(),
        "REFLEX_ROLLBACK_TOKEN_KEY": ring(),
        "REFLEX_ABUSEIPDB_API_KEY": "",
        "REFLEX_GREYNOISE_API_KEY": "",
        "REFLEX_INTAKE_HMAC_KEY": ring(1),
        "REFLEX_DISPATCH_JWT_KEY": key(),
        "REFLEX_ENGINE_JWT_KEY": ring(3),
        "TELEGRAM_BOT_TOKEN": "1000000001:" + secrets.token_urlsafe(27),
    }
    values.update(override)
    for name, value in values.items():
        (tmp_path / name).write_text(value + ("\n" if value else ""), encoding="utf-8")
    return tmp_path


def test_valid_runtime_set_passes(tmp_path):
    assert run("runtime", str(runtime_dir(tmp_path))).returncode == 0


@pytest.mark.parametrize(
    "name, value, why",
    [
        ("REFLEX_INTAKE_HMAC_KEY", "v1;active=k9;k1=" + "a" * 43, "not listed"),
        ("REFLEX_INTAKE_HMAC_KEY", "v2;active=k1;k1=" + "a" * 43, "must start with v1"),
        (
            "REFLEX_ENGINE_JWT_KEY",
            "v1;active=k1;k1=" + "a" * 43 + ";k1=" + "b" * 43,
            "duplicate kid",
        ),
        (
            "REFLEX_ENGINE_JWT_KEY",
            "v1;active=k1;" + ";".join(f"k{i}={'a' * 43}" for i in range(1, 6)),
            "at most 4",
        ),
        ("REFLEX_ROLLBACK_TOKEN_KEY", "v1;active=k1;k1=" + "a" * 42, "43-86"),
        ("REFLEX_ROLLBACK_TOKEN_KEY", "v1;active=k1;k1=" + "a" * 43 + " ", "whitespace"),
        ("REFLEX_ROLLBACK_TOKEN_KEY", "v1;active=k12345;k12345=" + "a" * 43, "malformed"),
        ("REFLEX_DISPATCH_JWT_KEY", "v1;active=k1;k1=" + "a" * 43, "single key"),
        ("REFLEX_SESSION_SECRET", "short", "single key"),
        ("REFLEX_DB_PASSWORD", "", "empty value"),
        ("REFLEX_DB_PASSWORD", "tooshort", "password must be"),
        ("REFLEX_DB_PASSWORD", " " + "p" * 20, "whitespace"),
        ("TELEGRAM_BOT_TOKEN", "not-a-token", "not a Telegram bot token"),
        ("TELEGRAM_BOT_TOKEN", "8240000000:" + "A" * 35, "not for bot 1000000001"),
        ("REFLEX_ABUSEIPDB_API_KEY", "none", "sentinel"),
        ("REFLEX_GREYNOISE_API_KEY", "bad key!", "plausible API key"),
    ],
)
def test_invalid_runtime_values_are_refused_without_echo(tmp_path, name, value, why):
    proc = run("runtime", str(runtime_dir(tmp_path, **{name: value})))
    assert proc.returncode == 1
    assert name in proc.stderr and why in proc.stderr
    if len(value) > 8:
        assert value.strip() not in proc.stderr


def test_missing_and_multiline_files_are_refused(tmp_path):
    d = runtime_dir(tmp_path)
    (d / "TELEGRAM_BOT_TOKEN").unlink()
    assert "TELEGRAM_BOT_TOKEN: not fetched" in run("runtime", str(d)).stderr
    d = runtime_dir(tmp_path)
    (d / "REFLEX_DB_PASSWORD").write_text("a" * 20 + "\n" + "b" * 20 + "\n", encoding="utf-8")
    assert "single line" in run("runtime", str(d)).stderr


def test_deploy_mode(tmp_path):
    (tmp_path / "REFLEX_DB_SUPERUSER_PASSWORD").write_text(secrets.token_urlsafe(24) + "\n")
    (tmp_path / "REFLEX_DB_OWNER_PASSWORD").write_text(secrets.token_urlsafe(24) + "\n")
    assert run("deploy", str(tmp_path)).returncode == 0
    same = secrets.token_urlsafe(24)
    (tmp_path / "REFLEX_DB_SUPERUSER_PASSWORD").write_text(same)
    (tmp_path / "REFLEX_DB_OWNER_PASSWORD").write_text(same)
    proc = run("deploy", str(tmp_path))
    assert proc.returncode == 1 and "must differ" in proc.stderr


RUNTIME_FETCHED = [
    "runtime:REFLEX_DB_PASSWORD",
    "runtime:REFLEX_SESSION_SECRET",
    "runtime:REFLEX_ROLLBACK_TOKEN_KEY",
    "runtime:REFLEX_ABUSEIPDB_API_KEY",
    "runtime:REFLEX_GREYNOISE_API_KEY",
    "intake:REFLEX_INTAKE_HMAC_KEY",
    "engine:REFLEX_DISPATCH_JWT_KEY",
    "engine:REFLEX_ENGINE_JWT_KEY",
    "telegram:TELEGRAM_BOT_TOKEN",
]
RUNTIME_RENDERED = [
    "machine/db_app_password",
    "operator/db_app_password",
    "worker/db_app_password",
    "backup/db_app_password",
    "migrate/db_app_scram_verifier",
    "machine/intake_hmac_keyring",
    "machine/engine_jwt_keyring",
    "machine/rollback_token_keyring",
    "operator/session_secret",
    "worker/dispatch_jwt_key",
    "worker/rollback_token_keyring",
    "worker/telegram_bot_token",
    "worker/abuseipdb_api_key",
    "worker/greynoise_api_key",
]
DEPLOY_FETCHED = [
    "migrate:REFLEX_DB_SUPERUSER_PASSWORD",
    "migrate:REFLEX_DB_OWNER_PASSWORD",
]
DEPLOY_RENDERED = [
    "db/db_superuser_password",
    "migrate/db_superuser_password",
    "migrate/db_owner_password",
]


def lists(tmp_path: Path, fetched: list[str], rendered: list[str]) -> tuple[str, str]:
    f, r = tmp_path / ".fetched", tmp_path / ".rendered"
    f.write_text("".join(x + "\n" for x in fetched))
    r.write_text("".join(x + "\n" for x in rendered))
    return str(f), str(r)


@pytest.mark.parametrize(
    "mode, fetched, rendered",
    [
        ("runtime", RUNTIME_FETCHED, RUNTIME_RENDERED),
        ("deploy", DEPLOY_FETCHED, DEPLOY_RENDERED),
    ],
)
def test_allocation_matches_11_2(tmp_path, mode, fetched, rendered):
    assert run("allocation", mode, *lists(tmp_path, fetched, rendered)).returncode == 0
    assert run("allocation", mode, *lists(tmp_path, fetched[:-1], rendered)).returncode == 1
    assert (
        run("allocation", mode, *lists(tmp_path, fetched, rendered + ["worker/x"])).returncode == 1
    )
    dup = run("allocation", mode, *lists(tmp_path, fetched + fetched[:1], rendered))
    assert dup.returncode == 1 and "repeated" in dup.stderr


def test_allocation_refuses_another_name_in_the_telegram_folder(tmp_path):
    fetched = RUNTIME_FETCHED + ["telegram:OTHER_BOT_TOKEN"]
    proc = run("allocation", "runtime", *lists(tmp_path, fetched, RUNTIME_RENDERED))
    assert proc.returncode == 1 and "unexpected telegram:OTHER_BOT_TOKEN" in proc.stderr


def test_allocation_unknown_mode(tmp_path):
    assert run("allocation", "restore-key", *lists(tmp_path, [], [])).returncode == 1


def _waivers(tmp_path: Path, items: list[dict]) -> str:
    p = tmp_path / "waivers.json"
    p.write_text(json.dumps(items))
    return str(p)


def test_enrichment_waivers(tmp_path):
    work = tmp_path / "w"
    work.mkdir()
    (work / "REFLEX_ABUSEIPDB_API_KEY").write_text("")
    (work / "REFLEX_GREYNOISE_API_KEY").write_text(secrets.token_hex(20) + "\n")
    int010 = {"tool": "qa-real-service", "id": "INT-010"}
    int011 = {"tool": "qa-real-service", "id": "INT-011"}
    assert run("enrichment-waivers", _waivers(tmp_path, []), str(work)).returncode == 0
    assert run("enrichment-waivers", _waivers(tmp_path, [int010]), str(work)).returncode == 0
    proc = run("enrichment-waivers", _waivers(tmp_path, [int010, int011]), str(work))
    assert proc.returncode == 1 and "INT-011" in proc.stderr
    missing = run("enrichment-waivers", str(tmp_path / "absent.json"), str(work))
    assert missing.returncode == 1 and "unreadable" in missing.stderr


def test_usage_error():
    assert run().returncode == 64
    assert run("export", "/tmp").returncode == 64


def test_grammar_mirrors_the_application_keyring():
    import importlib.util

    from reflex import constants

    spec = importlib.util.spec_from_file_location("validate_secrets", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    assert mod.KID_RE.pattern == constants.KID_RE.pattern
    assert mod.KEY_RE.pattern == constants.KEY_RE.pattern
    assert mod.RING_MAX_ENTRIES == constants.KEYRING_MAX_ENTRIES
    os.environ["REFLEX_ENV"] = str(_REFLEX_ENV)
    try:
        assert mod.expected_bot_id() == "1000000001"
    finally:
        del os.environ["REFLEX_ENV"]
