"""Key rings, single keys and configuration loading (spec 5.3.1, 5.3.2, 4.5 step 1, 11.2).

[REQ-SEC-004, REQ-SEC-008, REQ-CISO-007] Every key here is generated at test
time with ``secrets.token_urlsafe``; no key material is committed.
"""

from __future__ import annotations

import io
import json
import logging
import secrets
from pathlib import Path

import pytest

from reflex import config, logs
from conftest import REQUIRED_SITE_ENV, TEST_PROTECTED_AGENT_IDS
from reflex.constants import EX_CONFIG
from reflex.crypto import keyring
from reflex.crypto.keyring import KeyRing, KeyringError
from reflex.secretfiles import SecretFileError, read_secret, require_secret


def new_key(nbytes: int = 32) -> str:
    """One key as the runbook generates it (5.3.1): 32 bytes -> 43 characters."""
    return secrets.token_urlsafe(nbytes)


def ring_value(active: str, entries: dict[str, str]) -> str:
    return "v1;active=" + active + "".join(f";{kid}={key}" for kid, key in entries.items())


@pytest.fixture(autouse=True)
def _isolated_logging():
    root = logging.getLogger()
    saved = (list(root.handlers), list(root.filters), root.level)
    yield
    root.handlers[:] = saved[0]
    root.filters[:] = saved[1]
    root.setLevel(saved[2])
    logs.clear_registered_secrets()


# --------------------------------------------------------------------------
# parse(): valid rings
# --------------------------------------------------------------------------
def test_generated_key_shape():
    assert len(new_key()) == 43
    assert len(new_key(64)) == 86


def test_parse_valid_ring_keeps_order_and_active():
    k1, k2 = new_key(), new_key()
    ring = keyring.parse(ring_value("k2", {"k2": k2, "k1": k1}))
    assert isinstance(ring, KeyRing)
    assert ring.active == "k2"
    assert ring.kids == ("k2", "k1")
    assert len(ring) == 2
    assert "k1" in ring and "k3" not in ring


def test_key_bytes_are_the_ascii_of_the_base64url_string():
    # A-10: the HMAC key is the string's ASCII bytes, not its decoded bytes.
    k1 = new_key()
    ring = keyring.parse(ring_value("k1", {"k1": k1}))
    assert ring.active_key == k1.encode("ascii")
    assert ring.get("k1") == k1.encode("ascii")
    assert ring.get("k9") is None


def test_only_active_signs_every_entry_verifies_active_first():
    keys = {"k1": new_key(), "k2": new_key(), "k3": new_key()}
    ring = keyring.parse(ring_value("k2", keys))
    order = [kid for kid, _ in ring.candidates()]
    assert order == ["k2", "k1", "k3"]
    assert dict(ring.candidates()) == {k: v.encode() for k, v in keys.items()}
    assert ring.active_key == keys["k2"].encode()


def test_select_by_key_id():
    # 5.3.2: no kid -> every entry, active first; listed kid -> that one; unknown -> none.
    keys = {"k1": new_key(), "k2": new_key()}
    ring = keyring.parse(ring_value("k2", keys))
    assert [kid for kid, _ in ring.select(None)] == ["k2", "k1"]
    assert ring.select("k1") == [("k1", keys["k1"].encode())]
    assert ring.select("k7") == []


@pytest.mark.parametrize("count", [1, 2, 3, 4])
def test_up_to_four_entries(count):
    keys = {f"k{i}": new_key() for i in range(1, count + 1)}
    assert len(keyring.parse(ring_value("k1", keys))) == count


@pytest.mark.parametrize("kid", ["k0", "k1", "k12", "k9999", "k0001"])
def test_kid_forms_accepted(kid):
    assert keyring.parse(ring_value(kid, {kid: new_key()})).active == kid


@pytest.mark.parametrize("nbytes", [32, 48, 64])
def test_key_lengths_43_to_86_accepted(nbytes):
    key = new_key(nbytes)
    assert keyring.parse(ring_value("k1", {"k1": key})).active_key == key.encode()


# --------------------------------------------------------------------------
# parse(): every rule violation is a KeyringError without key material
# --------------------------------------------------------------------------
def _bad_cases() -> list[tuple[str, str]]:
    k = new_key()
    k2 = new_key()
    return [
        ("empty", ""),
        ("no version", f"active=k1;k1={k}"),
        ("wrong version", f"v2;active=k1;k1={k}"),
        ("upper version", f"V1;active=k1;k1={k}"),
        ("no active field", f"v1;k1={k}"),
        ("active not second", f"v1;k1={k};active=k1"),
        ("no entries", "v1;active=k1"),
        ("active not listed", f"v1;active=k2;k1={k}"),
        ("duplicate kid", f"v1;active=k1;k1={k};k1={k2}"),
        ("five entries", "v1;active=k1" + "".join(f";k{i}={new_key()}" for i in range(1, 6))),
        ("kid without digits", f"v1;active=k;k={k}"),
        ("kid five digits", f"v1;active=k12345;k12345={k}"),
        ("kid upper case", f"v1;active=K1;K1={k}"),
        ("kid other letter", f"v1;active=x1;x1={k}"),
        ("bad active kid", f"v1;active=key1;k1={k}"),
        ("entry without =", f"v1;active=k1;k1{k}"),
        ("trailing semicolon", f"v1;active=k1;k1={k};"),
        ("empty entry", f"v1;active=k1;;k1={k}"),
        ("key 42 chars", f"v1;active=k1;k1={k[:42]}"),
        ("key 87 chars", f"v1;active=k1;k1={new_key(64)}A"),
        ("key with padding", f"v1;active=k1;k1={k}="),
        ("key with plus", f"v1;active=k1;k1=+{k[1:]}"),
        ("key with slash", f"v1;active=k1;k1=/{k[1:]}"),
        ("empty key", "v1;active=k1;k1="),
        ("space inside", f"v1; active=k1;k1={k}"),
        ("trailing newline", f"v1;active=k1;k1={k}\n"),
        ("tab", f"v1;active=k1;\tk1={k}"),
        ("non-ascii", f"v1;active=k1;k1={k[:-1]}é"),
    ]


@pytest.mark.parametrize("label,value", _bad_cases(), ids=[c[0] for c in _bad_cases()])
def test_parse_rejects(label, value):
    with pytest.raises(KeyringError) as info:
        keyring.parse(value, name="intake_hmac_keyring")
    message = str(info.value)
    assert message.startswith("intake_hmac_keyring:")
    # No key material in the error: no run of 20+ base64url characters from the value.
    for part in value.replace("=", ";").split(";"):
        if len(part) >= 20:
            assert part not in message
            assert part[:20] not in message


def test_parse_rejects_non_string():
    with pytest.raises(KeyringError):
        keyring.parse(None)  # type: ignore[arg-type]


def test_repr_and_describe_hold_no_key_material():
    k1, k2 = new_key(), new_key()
    ring = keyring.parse(ring_value("k1", {"k1": k1, "k2": k2}))
    for text in (repr(ring), str(ring), json.dumps(ring.describe())):
        assert k1 not in text and k2 not in text
    assert ring.describe() == {"active": "k1", "kids": ["k1", "k2"]}


# --------------------------------------------------------------------------
# parse_single(): the dispatch key
# --------------------------------------------------------------------------
def test_parse_single_valid():
    key = new_key()
    assert keyring.parse_single(key, name="dispatch_jwt_key") == key.encode("ascii")


@pytest.mark.parametrize(
    "value",
    [
        "",
        "short",
        new_key()[:42],
        new_key(64) + "A",
        f"v1;active=k1;k1={new_key()}",  # a ring where a single key belongs
        new_key() + "=",
        new_key() + " ",
        " " + new_key(),
    ],
)
def test_parse_single_rejects(value):
    with pytest.raises(KeyringError) as info:
        keyring.parse_single(value, name="dispatch_jwt_key")
    if len(value) > 20:
        assert value.strip()[-20:] not in str(info.value)


# --------------------------------------------------------------------------
# secretfiles: one line, empty file = absent, errors name the file only
# --------------------------------------------------------------------------
def test_read_secret_strips_one_newline_and_empty_is_absent(tmp_path: Path):
    key = new_key()
    (tmp_path / "dispatch_jwt_key").write_text(key + "\n", encoding="ascii")
    (tmp_path / "abuseipdb_api_key").write_text("", encoding="ascii")
    (tmp_path / "greynoise_api_key").write_text("\n", encoding="ascii")
    assert read_secret("dispatch_jwt_key", tmp_path) == key
    assert read_secret("abuseipdb_api_key", tmp_path) is None
    assert read_secret("greynoise_api_key", tmp_path) is None
    with pytest.raises(SecretFileError, match="empty"):
        require_secret("abuseipdb_api_key", tmp_path)


@pytest.mark.parametrize(
    "content,needle",
    [
        (b"a\nb\n", "single line"),
        (b"abc\x00def", "single line"),
        (b"\xff\xfe", "not UTF-8"),
        (b"x" * (64 * 1024 + 1), "larger"),
    ],
)
def test_read_secret_rejects_malformed(tmp_path: Path, content: bytes, needle: str):
    (tmp_path / "session_secret").write_bytes(content)
    with pytest.raises(SecretFileError, match=needle) as info:
        read_secret("session_secret", tmp_path)
    assert "session_secret" in str(info.value)


def test_read_secret_missing_and_bad_names(tmp_path: Path):
    with pytest.raises(SecretFileError, match="missing"):
        read_secret("db_app_password", tmp_path)
    for name in ("../etc/passwd", "UPPER", "a/b", ""):
        with pytest.raises(SecretFileError, match="invalid secret file name"):
            read_secret(name, tmp_path)


def test_read_secret_refuses_symlink(tmp_path: Path):
    target = tmp_path / "real"
    target.write_text(new_key(), encoding="ascii")
    (tmp_path / "db_app_password").symlink_to(target)
    with pytest.raises(SecretFileError, match="unreadable") as info:
        read_secret("db_app_password", tmp_path)
    assert target.read_text() not in str(info.value)


# --------------------------------------------------------------------------
# config: settings (4.5 step 1) and per-service secrets (1.3, 11.2)
# --------------------------------------------------------------------------
BASE_ENV = {
    **REQUIRED_SITE_ENV,
    "REFLEX_TEST_AGENT_ID": "014",
    "REFLEX_TEST_AGENT_NAME": "reflex-test-01",
    "REFLEX_INTAKE_KEY_BINDINGS": json.dumps(
        {"k1": {"tenant": "tenant0", "manager": "wazuh-manager"},
         "k2": {"tenant": "tenant0", "manager": "wazuh-manager"}}
    ),
}


def env_with(tmp_path: Path, **overrides: str | None) -> dict[str, str]:
    env = dict(BASE_ENV, REFLEX_SECRETS_DIR=str(tmp_path))
    for k, v in overrides.items():
        if v is None:
            env.pop(k, None)
        else:
            env[k] = v
    return env


def write_machine_secrets(directory: Path) -> dict[str, str]:
    values = {
        "db_app_password": secrets.token_urlsafe(24),
        "intake_hmac_keyring": ring_value("k2", {"k2": new_key(), "k1": new_key()}),
        "engine_jwt_keyring": ring_value("k1", {"k1": new_key()}),
        "rollback_token_keyring": ring_value("k1", {"k1": new_key()}),
    }
    for name, value in values.items():
        (directory / name).write_text(value + "\n", encoding="ascii")
    return values


def write_worker_secrets(directory: Path, telegram: str = "") -> dict[str, str]:
    values = {
        "db_app_password": secrets.token_urlsafe(24),
        "dispatch_jwt_key": new_key(),
        "rollback_token_keyring": ring_value("k1", {"k1": new_key()}),
        "telegram_bot_token": telegram,
        "abuseipdb_api_key": "",
        "greynoise_api_key": "",
    }
    for name, value in values.items():
        (directory / name).write_text(value + ("\n" if value else ""), encoding="ascii")
    return values


def test_settings_defaults_are_the_spec_values(tmp_path: Path):
    s = config.load_settings(env_with(tmp_path))
    assert s.engine_base_url == "http://100.64.0.20:8471"
    assert s.telegram_bot_id == 1000000001
    assert s.approval_chat_id == 1000000002
    assert s.telegram_api_base == "https://api.telegram.org"
    assert str(s.operator_forward_gateway) == "10.247.72.1"
    assert s.intake_min_level == 10
    assert s.intake_stale_after_s == 86400
    assert (s.db_host, s.db_port, s.db_name) == ("db", 5432, "reflex")
    assert s.test_agent_id == "014" and s.test_agent_name == "reflex-test-01"
    assert s.intake_key_bindings["k1"] == config.IntakeBinding("tenant0", "wazuh-manager")
    assert s.test_mode is False


def test_env_example_parses(tmp_path: Path):
    # .env.example is the documented shape of reflex.env; it must load (with a test pin).
    root = Path(__file__).resolve().parents[2]
    env: dict[str, str] = {}
    for line in (root / ".env.example").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#") and "=" in line:
            k, _, v = line.partition("=")
            env[k] = v
    env["REFLEX_TEST_AGENT_ID"] = "014"
    s = config.load_settings(env)
    assert set(s.intake_key_bindings) == {"k1"}


@pytest.mark.parametrize("agent_id", sorted(TEST_PROTECTED_AGENT_IDS))
def test_production_agent_pin_refused(tmp_path: Path, agent_id: str):
    with pytest.raises(config.ConfigError, match="production agent"):
        config.load_settings(env_with(tmp_path, REFLEX_TEST_AGENT_ID=agent_id))


@pytest.mark.parametrize("agent_id", ["14", "abc", "123456", "01 4"])
def test_malformed_agent_pin_refused(tmp_path: Path, agent_id: str):
    with pytest.raises(config.ConfigError):
        config.load_settings(env_with(tmp_path, REFLEX_TEST_AGENT_ID=agent_id))


def test_unset_agent_pin_means_no_target(tmp_path: Path):
    assert config.load_settings(env_with(tmp_path, REFLEX_TEST_AGENT_ID="")).test_agent_id is None


@pytest.mark.parametrize("name", [None, "", "a" * 65, "bad name", "bad/name", "näme"])
def test_test_agent_name_refused(tmp_path: Path, name: str | None):
    with pytest.raises(config.ConfigError, match="REFLEX_TEST_AGENT_NAME"):
        config.load_settings(env_with(tmp_path, REFLEX_TEST_AGENT_NAME=name))


@pytest.mark.parametrize(
    "key,value",
    [
        ("REFLEX_INTAKE_MIN_LEVEL", "17"),
        ("REFLEX_INTAKE_MIN_LEVEL", "-1"),
        ("REFLEX_INTAKE_STALE_AFTER_S", "1.5"),
        ("REFLEX_DB_PORT", "70000"),
        ("REFLEX_ENGINE_BASE_URL", "ftp://100.64.0.20:8471"),
        ("REFLEX_ENGINE_BASE_URL", "http://user:pw@100.64.0.20:8471"),
        ("REFLEX_ENGINE_BASE_URL", "http://100.64.0.20:8471/webhook"),
        ("REFLEX_TELEGRAM_API_BASE", "https://api.telegram.org/?x=1"),
        ("REFLEX_OPERATOR_FORWARD_GATEWAY", "gateway"),
        ("REFLEX_TEST_MODE", "yes"),
        ("REFLEX_INTAKE_KEY_BINDINGS", "not json"),
        ("REFLEX_INTAKE_KEY_BINDINGS", "[]"),
        ("REFLEX_INTAKE_KEY_BINDINGS", '{"key1":{"tenant":"tenant0","manager":"m"}}'),
        ("REFLEX_INTAKE_KEY_BINDINGS", '{"k1":{"tenant":"Tenant0","manager":"m"}}'),
        ("REFLEX_INTAKE_KEY_BINDINGS", '{"k1":{"tenant":"tenant0"}}'),
        ("REFLEX_INTAKE_KEY_BINDINGS", '{"k1":{"tenant":"tenant0","manager":""}}'),
    ],
)
def test_invalid_settings_refused(tmp_path: Path, key: str, value: str):
    with pytest.raises(config.ConfigError, match=key):
        config.load_settings(env_with(tmp_path, **{key: value}))


def test_machine_secrets_load_and_register_for_redaction(tmp_path: Path):
    values = write_machine_secrets(tmp_path)
    s = config.load_settings(env_with(tmp_path))
    m = config.load_machine_secrets(s)
    assert m.intake_ring.active == "k2" and m.intake_ring.kids == ("k2", "k1")
    assert m.db_app_password == values["db_app_password"]
    for text in (repr(m), repr(s)):
        for value in values.values():
            assert value not in text
    # Each key inside a ring is masked verbatim, not only the whole ring string.
    single = m.engine_ring.active_key.decode()
    assert single not in logs.redact(f"leaked {single} here")


def test_intake_kid_without_binding_refused(tmp_path: Path):
    write_machine_secrets(tmp_path)
    bindings = json.dumps({"k2": {"tenant": "tenant0", "manager": "wazuh-manager"}})
    s = config.load_settings(env_with(tmp_path, REFLEX_INTAKE_KEY_BINDINGS=bindings))
    with pytest.raises(config.ConfigError, match="k1"):
        config.load_machine_secrets(s)


def test_worker_secrets_empty_optional_files(tmp_path: Path):
    values = write_worker_secrets(tmp_path)
    w = config.load_worker_secrets(config.load_settings(env_with(tmp_path)))
    assert w.dispatch_key == values["dispatch_jwt_key"].encode()
    assert w.telegram_bot_token is None  # Telegram subsystem error, the worker runs (6.1)
    assert w.abuseipdb_api_key is None and w.greynoise_api_key is None
    assert values["dispatch_jwt_key"] not in repr(w)


def test_worker_dispatch_key_must_be_single(tmp_path: Path):
    write_worker_secrets(tmp_path)
    (tmp_path / "dispatch_jwt_key").write_text(ring_value("k1", {"k1": new_key()}))
    with pytest.raises(KeyringError, match="dispatch_jwt_key"):
        config.load_worker_secrets(config.load_settings(env_with(tmp_path)))


def test_operator_backup_migrate_secrets(tmp_path: Path):
    for name in ("db_app_password", "session_secret", "db_superuser_password",
                 "db_owner_password", "db_app_scram_verifier"):
        (tmp_path / name).write_text(secrets.token_urlsafe(24) + "\n")
    s = config.load_settings(env_with(tmp_path))
    assert config.load_operator_secrets(s).session_secret
    assert config.load_backup_secrets(s).db_app_password
    assert config.load_migrate_secrets(s).db_app_scram_verifier
    (tmp_path / "session_secret").write_text("")
    with pytest.raises(SecretFileError, match="session_secret is empty"):
        config.load_operator_secrets(s)


# --------------------------------------------------------------------------
# Exit 78 at startup (4.5 step 1, 5.3.1), with no key material in the log
# --------------------------------------------------------------------------
def _capture() -> io.StringIO:
    stream = io.StringIO()
    logs.configure("test", stream=stream)
    return stream


def test_bad_ring_exits_78_without_leaking(tmp_path: Path):
    values = write_machine_secrets(tmp_path)
    bad_key = new_key()[:40]
    bad_ring = ring_value("k1", {"k1": bad_key})
    (tmp_path / "engine_jwt_keyring").write_text(bad_ring + "\n")
    stream = _capture()
    s = config.load_settings(env_with(tmp_path))
    with pytest.raises(SystemExit) as info:
        config.load_or_exit(config.load_machine_secrets, s)
    assert info.value.code == EX_CONFIG == 78
    out = stream.getvalue()
    line = json.loads(out.strip().splitlines()[-1])
    assert line["event"] == "config_error" and line["level"] == "CRITICAL"
    assert "engine_jwt_keyring" in line["detail"]
    assert bad_key not in out
    for value in values.values():
        assert value not in out


def test_production_pin_exits_78(tmp_path: Path):
    stream = _capture()
    with pytest.raises(SystemExit) as info:
        config.load_or_exit(config.load_settings, env_with(tmp_path, REFLEX_TEST_AGENT_ID="000"))
    assert info.value.code == 78
    assert '"event":"config_error"' in stream.getvalue()


def test_missing_secret_file_exits_78(tmp_path: Path):
    _capture()
    s = config.load_settings(env_with(tmp_path))
    with pytest.raises(SystemExit) as info:
        config.load_or_exit(config.load_worker_secrets, s)
    assert info.value.code == 78


def test_load_or_exit_passes_other_errors_through(tmp_path: Path):
    def boom() -> None:
        raise RuntimeError("not a configuration error")

    with pytest.raises(RuntimeError):
        config.load_or_exit(boom)
