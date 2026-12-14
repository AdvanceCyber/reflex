"""Typed settings from the environment and secrets from /run/secrets (spec 1.3, 4.5, 5.3, 11.2).

Non-secret settings come from ``/opt/reflex/reflex.env`` (Compose ``env_file``)
as ``REFLEX_*`` environment variables; secrets come only as files under
``/run/secrets`` (``REFLEX_SECRETS_DIR`` in tests), one set per service as
allocated in spec 1.3 and 11.2 `[REQ-SEC-008]`. Every loaded secret value, and
every key inside a ring, is registered with :mod:`reflex.logs` so the redaction
filter masks it verbatim `[REQ-SEC-009]`.

Any configuration error raises :class:`ConfigError` (or the
:class:`~reflex.secretfiles.SecretFileError` /
:class:`~reflex.crypto.keyring.KeyringError` it wraps); :func:`load_or_exit`
turns it into one ``config_error`` log line and exit 78 `[REQ-SEC-004,
REQ-CISO-007]`. No error message carries a secret value.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import sys
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, NoReturn

from reflex import logs
from reflex.constants import (
    AGENT_ID_RE,
    EX_CONFIG,
    INTAKE_MIN_LEVEL_DEFAULT,
    INTAKE_STALE_AFTER_S_DEFAULT,
    KID_RE,
    MANAGER_AGENT_ID,
    TENANT_SLUG_RE,
    TEST_AGENT_NAME_RE,
)
from reflex.crypto import keyring
from reflex.crypto.keyring import KeyRing, KeyringError
from reflex.secretfiles import DEFAULT_SECRETS_DIR, SecretFileError, read_secret, require_secret

log = logging.getLogger("reflex.config")


class ConfigError(Exception):
    """A setting or secret is missing or invalid. The message never holds a secret."""


# --------------------------------------------------------------------------
# Defaults (sections 4.4, 5.4, 5.9.4, 6.1). Site values (the engine URL, the
# Telegram bot and chat IDs, the protected agent IDs) have no default: every
# deployment states them in its own, uncommitted settings file.
# --------------------------------------------------------------------------
DEFAULT_DB_HOST = "db"
DEFAULT_DB_PORT = 5432
DEFAULT_DB_NAME = "reflex"
DEFAULT_TELEGRAM_API_BASE = "https://api.telegram.org"
DEFAULT_OPERATOR_FORWARD_GATEWAY = "10.247.72.1"


@dataclass(frozen=True)
class IntakeBinding:
    """The (tenant slug, manager name) pair one intake kid is bound to (5.3.3)."""

    tenant: str
    manager: str


@dataclass(frozen=True)
class Settings:
    """Non-secret settings shared by every Reflex process."""

    db_host: str
    db_port: int
    db_name: str
    secrets_dir: Path
    intake_min_level: int
    intake_stale_after_s: int
    intake_key_bindings: Mapping[str, IntakeBinding]
    engine_base_url: str
    telegram_bot_id: int
    approval_chat_id: int
    telegram_api_base: str
    # Agents the test-agent pin may never name; always includes the manager (000).
    protected_agent_ids: frozenset[str]
    # None while no test agent is enrolled: then no agent is ever a target (10.3 check 5).
    test_agent_id: str | None
    test_agent_name: str
    operator_forward_gateway: ipaddress.IPv4Address | ipaddress.IPv6Address
    test_mode: bool


def _get(env: Mapping[str, str], name: str) -> str | None:
    value = env.get(name)
    if value is None:
        return None
    value = value.strip()
    return value or None


def _int(env: Mapping[str, str], name: str, default: int, lo: int, high: int) -> int:
    raw = _get(env, name)
    if raw is None:
        return default
    if not raw.isascii() or not raw.isdigit():
        raise ConfigError(f"{name} must be a non-negative integer")
    value = int(raw)
    if not lo <= value <= high:
        raise ConfigError(f"{name} must be between {lo} and {high}")
    return value


def _required_int(env: Mapping[str, str], name: str, lo: int, high: int) -> int:
    if _get(env, name) is None:
        raise ConfigError(f"{name} is required (a site setting with no default)")
    return _int(env, name, 0, lo, high)


def parse_protected_agent_ids(raw: str | None) -> frozenset[str]:
    """Parse ``REFLEX_PROTECTED_AGENT_IDS``: comma-separated agent IDs; 000 is always added."""
    name = "REFLEX_PROTECTED_AGENT_IDS"
    if raw is None:
        raise ConfigError(f"{name} is required (a site setting with no default)")
    ids = {part.strip() for part in raw.split(",") if part.strip()}
    for agent_id in ids:
        if not AGENT_ID_RE.fullmatch(agent_id):
            raise ConfigError(f"{name} must list Wazuh agent IDs (3-5 digits)")
    return frozenset(ids | {MANAGER_AGENT_ID})


def _url(env: Mapping[str, str], name: str, default: str | None,
         schemes: tuple[str, ...]) -> str:
    raw = _get(env, name) or default
    if raw is None:
        raise ConfigError(f"{name} is required (a site setting with no default)")
    parsed = urllib.parse.urlsplit(raw)
    if (
        parsed.scheme not in schemes
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
    ):
        raise ConfigError(
            f"{name} must be a plain {'/'.join(schemes)} base URL (no credentials, path or query)"
        )
    return raw.rstrip("/")


def parse_intake_key_bindings(raw: str | None) -> Mapping[str, IntakeBinding]:
    """Parse ``REFLEX_INTAKE_KEY_BINDINGS`` (5.3.3); an unset value is an empty mapping."""
    name = "REFLEX_INTAKE_KEY_BINDINGS"
    if raw is None:
        return MappingProxyType({})
    try:
        data = json.loads(raw)
    except ValueError:
        raise ConfigError(f"{name} is not valid JSON") from None
    if not isinstance(data, dict):
        raise ConfigError(f"{name} must be a JSON object keyed by kid")
    bindings: dict[str, IntakeBinding] = {}
    for kid, value in data.items():
        if not KID_RE.fullmatch(kid):
            raise ConfigError(f"{name}: key {kid!r} is not a kid (k<1-4 digits>)")
        if not isinstance(value, dict) or set(value) != {"tenant", "manager"}:
            raise ConfigError(f"{name}: {kid} must be an object with exactly tenant and manager")
        tenant, manager = value["tenant"], value["manager"]
        if not isinstance(tenant, str) or not TENANT_SLUG_RE.fullmatch(tenant):
            raise ConfigError(f"{name}: {kid} tenant is not a tenant slug")
        if not isinstance(manager, str) or not manager or len(manager) > 255:
            raise ConfigError(f"{name}: {kid} manager must be a non-empty string")
        bindings[kid] = IntakeBinding(tenant=tenant, manager=manager)
    return MappingProxyType(bindings)


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Read and validate every non-secret setting (4.5 step 1)."""
    env = os.environ if env is None else env

    protected = parse_protected_agent_ids(_get(env, "REFLEX_PROTECTED_AGENT_IDS"))
    agent_id = _get(env, "REFLEX_TEST_AGENT_ID")
    if agent_id is not None:
        if not AGENT_ID_RE.fullmatch(agent_id):
            raise ConfigError("REFLEX_TEST_AGENT_ID must be a Wazuh agent ID (3-5 digits)")
        if agent_id in protected:
            raise ConfigError(
                f"REFLEX_TEST_AGENT_ID {agent_id} is a production agent; refusing to start"
            )
    agent_name = _get(env, "REFLEX_TEST_AGENT_NAME")
    if agent_name is None or not TEST_AGENT_NAME_RE.fullmatch(agent_name):
        raise ConfigError("REFLEX_TEST_AGENT_NAME is absent or not ^[A-Za-z0-9._-]{1,64}$")

    gateway_raw = _get(env, "REFLEX_OPERATOR_FORWARD_GATEWAY") or DEFAULT_OPERATOR_FORWARD_GATEWAY
    try:
        gateway = ipaddress.ip_address(gateway_raw)
    except ValueError:
        raise ConfigError("REFLEX_OPERATOR_FORWARD_GATEWAY is not an IP address") from None

    db_host = _get(env, "REFLEX_DB_HOST") or DEFAULT_DB_HOST
    db_name = _get(env, "REFLEX_DB_NAME") or DEFAULT_DB_NAME
    if any(ch.isspace() or ch in "='\\" for ch in db_host + db_name):
        raise ConfigError("REFLEX_DB_HOST and REFLEX_DB_NAME must be plain names")

    test_mode_raw = _get(env, "REFLEX_TEST_MODE")
    if test_mode_raw not in (None, "0", "1"):
        raise ConfigError("REFLEX_TEST_MODE must be 0 or 1 when set")

    return Settings(
        db_host=db_host,
        db_port=_int(env, "REFLEX_DB_PORT", DEFAULT_DB_PORT, 1, 65535),
        db_name=db_name,
        secrets_dir=Path(_get(env, "REFLEX_SECRETS_DIR") or DEFAULT_SECRETS_DIR),
        intake_min_level=_int(env, "REFLEX_INTAKE_MIN_LEVEL", INTAKE_MIN_LEVEL_DEFAULT, 0, 16),
        intake_stale_after_s=_int(
            env, "REFLEX_INTAKE_STALE_AFTER_S", INTAKE_STALE_AFTER_S_DEFAULT, 1, 2**31 - 1
        ),
        intake_key_bindings=parse_intake_key_bindings(_get(env, "REFLEX_INTAKE_KEY_BINDINGS")),
        engine_base_url=_url(env, "REFLEX_ENGINE_BASE_URL", None, ("http", "https")),
        telegram_bot_id=_required_int(env, "REFLEX_TELEGRAM_BOT_ID", 1, 2**63 - 1),
        approval_chat_id=_required_int(env, "REFLEX_TELEGRAM_APPROVAL_CHAT_ID", 1, 2**63 - 1),
        telegram_api_base=_url(env, "REFLEX_TELEGRAM_API_BASE", DEFAULT_TELEGRAM_API_BASE,
                               ("https", "http")),
        protected_agent_ids=protected,
        test_agent_id=agent_id,
        test_agent_name=agent_name,
        operator_forward_gateway=gateway,
        test_mode=test_mode_raw == "1",
    )


# --------------------------------------------------------------------------
# Secrets per service (spec 1.3 secrets column, 11.2 allocation)
# --------------------------------------------------------------------------
def _ring(name: str, directory: Path) -> KeyRing:
    ring = keyring.parse(require_secret(name, directory), name=name)
    for _kid, key in ring.candidates():
        logs.register_secret_value(key.decode("ascii"))
    return ring


def _single_key(name: str, directory: Path) -> bytes:
    key = keyring.parse_single(require_secret(name, directory), name=name)
    logs.register_secret_value(key.decode("ascii"))
    return key


@dataclass(frozen=True)
class MachineSecrets:
    """``reflex-machine``: DB password, intake, engine and rollback rings."""

    db_app_password: str = field(repr=False)
    intake_ring: KeyRing
    engine_ring: KeyRing
    rollback_ring: KeyRing


@dataclass(frozen=True)
class OperatorSecrets:
    """``reflex-operator``: DB password and the session secret."""

    db_app_password: str = field(repr=False)
    session_secret: str = field(repr=False)


@dataclass(frozen=True)
class WorkerSecrets:
    """``reflex-worker``. ``None`` is an empty file: Telegram error, provider disabled."""

    db_app_password: str = field(repr=False)
    dispatch_key: bytes = field(repr=False)
    rollback_ring: KeyRing
    telegram_bot_token: str | None = field(repr=False)
    abuseipdb_api_key: str | None = field(repr=False)
    greynoise_api_key: str | None = field(repr=False)


@dataclass(frozen=True)
class BackupSecrets:
    """``reflex-backup``: DB password."""

    db_app_password: str = field(repr=False)


@dataclass(frozen=True)
class MigrateSecrets:
    """``migrate``: superuser and owner passwords and the app SCRAM verifier (3.1)."""

    db_superuser_password: str = field(repr=False)
    db_owner_password: str = field(repr=False)
    db_app_scram_verifier: str = field(repr=False)


def check_intake_bindings(ring: KeyRing, bindings: Mapping[str, IntakeBinding]) -> None:
    """Every intake ring entry needs a binding (5.3.3); tenant existence is checked in the DB."""
    missing = [kid for kid in ring.kids if kid not in bindings]
    if missing:
        raise ConfigError(
            f"REFLEX_INTAKE_KEY_BINDINGS has no binding for intake kid(s) {', '.join(missing)}"
        )


def load_machine_secrets(settings: Settings) -> MachineSecrets:
    d = settings.secrets_dir
    secrets = MachineSecrets(
        db_app_password=require_secret("db_app_password", d),
        intake_ring=_ring("intake_hmac_keyring", d),
        engine_ring=_ring("engine_jwt_keyring", d),
        rollback_ring=_ring("rollback_token_keyring", d),
    )
    check_intake_bindings(secrets.intake_ring, settings.intake_key_bindings)
    return secrets


def load_operator_secrets(settings: Settings) -> OperatorSecrets:
    d = settings.secrets_dir
    return OperatorSecrets(
        db_app_password=require_secret("db_app_password", d),
        session_secret=require_secret("session_secret", d),
    )


def load_worker_secrets(settings: Settings) -> WorkerSecrets:
    d = settings.secrets_dir
    return WorkerSecrets(
        db_app_password=require_secret("db_app_password", d),
        dispatch_key=_single_key("dispatch_jwt_key", d),
        rollback_ring=_ring("rollback_token_keyring", d),
        telegram_bot_token=read_secret("telegram_bot_token", d),
        abuseipdb_api_key=read_secret("abuseipdb_api_key", d),
        greynoise_api_key=read_secret("greynoise_api_key", d),
    )


def load_backup_secrets(settings: Settings) -> BackupSecrets:
    return BackupSecrets(db_app_password=require_secret("db_app_password", settings.secrets_dir))


def load_migrate_secrets(settings: Settings) -> MigrateSecrets:
    d = settings.secrets_dir
    return MigrateSecrets(
        db_superuser_password=require_secret("db_superuser_password", d),
        db_owner_password=require_secret("db_owner_password", d),
        db_app_scram_verifier=require_secret("db_app_scram_verifier", d),
    )


# --------------------------------------------------------------------------
# Test-agent identity gate query (10.3, 12.9) [REQ-CISO-007]
# --------------------------------------------------------------------------
_GATE_BASELINE_SQL = (
    "SELECT value FROM reflex.settings WHERE tenant_id IS NULL AND key = 'test_agent_gate'"
)
_GATE_SQL = (
    "SELECT id, received_at FROM reflex.alerts WHERE agent_id = %(pin)s"
    " AND (%(b_at)s::timestamptz IS NULL OR (received_at, id) > (%(b_at)s::timestamptz,"
    " %(b_id)s::uuid)) AND agent_name <> %(name)s"
    " ORDER BY received_at DESC, id DESC LIMIT 1"
)


def test_agent_gate(conn: Any, settings: Settings) -> tuple[str, Any] | None:
    """The newest alert contradicting the test-agent pin, or ``None`` (10.3).

    Scans every ``reflex.alerts`` row with ``agent_id = REFLEX_TEST_AGENT_ID``
    after the acknowledged baseline ``(baseline_received_at, baseline_alert_id)``
    of ``settings.test_agent_gate`` (all rows while the baseline is null) whose
    ``agent_name`` differs from ``REFLEX_TEST_AGENT_NAME``, as one indexed query
    (``alerts_agent_recv``). No pinned agent ID means nothing can contradict
    the pin. ``conn`` is a synchronous psycopg connection; the caller owns the
    transaction. Returns ``(alert_id, received_at)``.
    """
    if settings.test_agent_id is None:
        return None
    row = conn.execute(_GATE_BASELINE_SQL).fetchone()
    gate = row[0] if row is not None and isinstance(row[0], dict) else {}
    b_at, b_id = gate.get("baseline_received_at"), gate.get("baseline_alert_id")
    if b_at is None or b_id is None:
        b_at = b_id = None
    found = conn.execute(_GATE_SQL, {"pin": settings.test_agent_id, "b_at": b_at,
                                     "b_id": b_id, "name": settings.test_agent_name}).fetchone()
    if found is None:
        return None
    return str(found[0]), found[1]


test_agent_gate.__test__ = False  # type: ignore[attr-defined]  # not a pytest test function


# --------------------------------------------------------------------------
# Exit 78 on any configuration error (4.5 step 1, 5.3.1)
# --------------------------------------------------------------------------
CONFIG_ERRORS = (ConfigError, SecretFileError, KeyringError)


def config_exit(exc: BaseException) -> NoReturn:
    """Log one ``config_error`` line (redacted like every line) and exit 78."""
    logs.log_event(log, "config_error", logging.CRITICAL,
                   error=exc.__class__.__name__, detail=str(exc))
    sys.exit(EX_CONFIG)


def load_or_exit[T](loader: Callable[..., T], *args: object) -> T:
    """Call ``loader(*args)``; on a configuration error, log it and exit 78."""
    try:
        return loader(*args)
    except CONFIG_ERRORS as exc:
        config_exit(exc)


# --------------------------------------------------------------------------
# File paths of the worker and backup services (spec 1.3, 12.3, 12.7) (WP-10)
# --------------------------------------------------------------------------
DEFAULT_HEARTBEAT_FILE = "/run/reflex/heartbeat"
DEFAULT_ANCHOR_LOG = "/var/log/reflex/anchor.log"
# The worker mounts the backup status volume read-only here (1.3) ...
DEFAULT_WORKER_BACKUP_STATUS_FILE = "/var/lib/reflex-backup-status/backup-status.json"
# ... and reflex-backup mounts the same volume read-write at /status (12.3).
DEFAULT_BACKUP_STATUS_DIR = "/status"
DEFAULT_BACKUP_DIR = "/backups"
DEFAULT_BACKUP_RECIPIENT_FILE = "/app/backup-age-recipient.txt"


@dataclass(frozen=True)
class RuntimePaths:
    """Files the worker and ``reflex-backup`` read and write (Compose mounts, spec 1.3).

    Every path has the production default; ``REFLEX_*`` variables move them
    for tests and the scratch stack. ``pg_dump`` and ``age`` are looked up on
    ``PATH`` unless ``REFLEX_PG_DUMP`` / ``REFLEX_AGE`` name another binary.
    """

    heartbeat_file: Path
    anchor_log: Path
    worker_backup_status_file: Path
    backup_status_dir: Path
    backup_dir: Path
    backup_recipient_file: Path
    pg_dump: str
    age: str


def load_runtime_paths(env: Mapping[str, str] | None = None) -> RuntimePaths:
    """Read the :class:`RuntimePaths` (absolute paths only)."""
    env = os.environ if env is None else env

    def path(name: str, default: str) -> Path:
        value = Path(_get(env, name) or default)
        if not value.is_absolute():
            raise ConfigError(f"{name} must be an absolute path")
        return value

    return RuntimePaths(
        heartbeat_file=path("REFLEX_HEARTBEAT_FILE", DEFAULT_HEARTBEAT_FILE),
        anchor_log=path("REFLEX_ANCHOR_LOG", DEFAULT_ANCHOR_LOG),
        worker_backup_status_file=path("REFLEX_WORKER_BACKUP_STATUS_FILE",
                                       DEFAULT_WORKER_BACKUP_STATUS_FILE),
        backup_status_dir=path("REFLEX_BACKUP_STATUS_DIR", DEFAULT_BACKUP_STATUS_DIR),
        backup_dir=path("REFLEX_BACKUP_DIR", DEFAULT_BACKUP_DIR),
        backup_recipient_file=path("REFLEX_BACKUP_RECIPIENT_FILE",
                                   DEFAULT_BACKUP_RECIPIENT_FILE),
        pg_dump=_get(env, "REFLEX_PG_DUMP") or "pg_dump",
        age=_get(env, "REFLEX_AGE") or "age",
    )
