"""Host watchdog configuration (erratum E-04) — standard library only (host module).

Two root-owned, non-secret ``KEY=VALUE`` files are read:

- ``/opt/reflex/reflex.env`` (installed by ``deploy.sh``): the Telegram bot ID,
  the approval chat ID and the API base, so the watchdog alerts in the same
  chat as Reflex (6.1);
- ``/opt/reflex/watchdog.env`` (``deploy/reflex-host/reflex-watchdog.env``): every
  ``WATCHDOG_*`` setting below. A missing key takes the default shown in
  :data:`DEFAULTS`; an unknown ``WATCHDOG_*`` key is a configuration error, so
  a typo cannot silently switch a check off.

Secrets are never read from the environment or argv: the bot token and the
callback key come from the files ``render-secrets.sh`` writes (11.3).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from reflex.constants import (
    WATCHDOG_ALERT_AFTER_DEFAULT,
    WATCHDOG_REALERT_S_DEFAULT,
    WATCHDOG_SNOOZE_S_DEFAULT,
)

REFLEX_ENV: Final = Path("/opt/reflex/reflex.env")
WATCHDOG_ENV: Final = Path("/opt/reflex/watchdog.env")
KEY_RE: Final = re.compile(r"[A-Z][A-Z0-9_]*")
SERVICE_RE: Final = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
CONTAINER_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
IFACE_RE: Final = re.compile(r"[A-Za-z0-9_.-]{1,15}")

DEFAULTS: Final = {
    "WATCHDOG_STATE_DIR": "/var/lib/reflex-watchdog",
    "WATCHDOG_STATUS_FILE": "/var/lib/reflex-watchdog-status/status.json",
    "WATCHDOG_TOKEN_FILE": "/opt/reflex/secrets/worker/telegram_bot_token",
    "WATCHDOG_KEYRING_FILE": "/opt/reflex/secrets/worker/rollback_token_keyring",
    "WATCHDOG_DOCKER": "/usr/bin/docker",
    "WATCHDOG_COMPOSE_PROJECT": "reflex",
    "WATCHDOG_COMPOSE_FILE": "/opt/reflex/compose.yaml",
    "WATCHDOG_COMPOSE_ENV_FILE": "/opt/reflex/image.env",
    "WATCHDOG_SERVICES": "db,reflex-machine,reflex-operator,reflex-worker,reflex-backup",
    "WATCHDOG_ONESHOT_SERVICES": "migrate",
    "WATCHDOG_SYNC_SERVICE": "reflex-worker",
    # Site values: no default. WATCHDOG_MESH_IP is the Reflex host's own mesh
    # address; WATCHDOG_ENGINE_ADDR is required only when the engine check is on.
    "WATCHDOG_MESH_IP": "",
    "WATCHDOG_MESH_IF": "wt0",
    "WATCHDOG_MACHINE_PORT": "8470",
    "WATCHDOG_OPERATOR_PORT": "8472",
    "WATCHDOG_NETFILTER_SCRIPT": "/usr/local/sbin/reflex-netfilter.sh",
    "WATCHDOG_BACKUP_STATUS_FILE":
        "/var/lib/docker/volumes/reflex_reflex-backup-status/_data/backup-status.json",
    "WATCHDOG_BACKUP_MAX_AGE_S": "93600",
    "WATCHDOG_HEARTBEAT_MAX_AGE_S": "30",
    "WATCHDOG_TEST_AGENT_CONTAINER": "",
    "WATCHDOG_ENGINE_CHECK_ENABLED": "0",
    "WATCHDOG_ENGINE_ADDR": "",
    "WATCHDOG_MESH_MGMT_URL": "",
    "WATCHDOG_ALERT_AFTER": str(WATCHDOG_ALERT_AFTER_DEFAULT),
    "WATCHDOG_REALERT_S": str(WATCHDOG_REALERT_S_DEFAULT),
    "WATCHDOG_SNOOZE_S": str(WATCHDOG_SNOOZE_S_DEFAULT),
    "WATCHDOG_PROBE_TIMEOUT_S": "5",
    "WATCHDOG_TELEGRAM_ENABLED": "1",
    "WATCHDOG_SYNC_ENABLED": "1",
}


class WatchdogConfigError(ValueError):
    """The watchdog configuration is invalid (exit 78)."""


def parse_env_text(text: str, *, name: str) -> dict[str, str]:
    """``KEY=VALUE`` lines; ``#`` comments and blank lines skipped; values verbatim."""
    out: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or not KEY_RE.fullmatch(key):
            raise WatchdogConfigError(f"{name} line {number}: not KEY=VALUE")
        if key in out:
            raise WatchdogConfigError(f"{name} line {number}: duplicate key {key}")
        out[key] = value.strip()
    return out


def read_env_file(path: Path) -> dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise WatchdogConfigError(f"cannot read {path}: {type(exc).__name__}") from None
    return parse_env_text(text, name=str(path))


def _int(values: Mapping[str, str], key: str, lo: int, high: int) -> int:
    raw = values[key]
    if not re.fullmatch(r"-?[0-9]{1,12}", raw):
        raise WatchdogConfigError(f"{key} must be an integer")
    value = int(raw)
    if not lo <= value <= high:
        raise WatchdogConfigError(f"{key} must be between {lo} and {high}")
    return value


def _flag(values: Mapping[str, str], key: str) -> bool:
    raw = values[key]
    if raw not in ("0", "1"):
        raise WatchdogConfigError(f"{key} must be 0 or 1")
    return raw == "1"


def _abs_path(values: Mapping[str, str], key: str) -> Path:
    raw = values[key]
    if not raw.startswith("/") or "\x00" in raw:
        raise WatchdogConfigError(f"{key} must be an absolute path")
    return Path(raw)


def _ipv4(raw: str, key: str) -> str:
    try:
        return str(ipaddress.IPv4Address(raw))
    except ValueError:
        raise WatchdogConfigError(f"{key} must be an IPv4 address") from None


def _host_port(raw: str, key: str) -> tuple[str, int]:
    host, sep, port = raw.rpartition(":")
    if not sep or not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise WatchdogConfigError(f"{key} must be <IPv4>:<port>")
    return _ipv4(host, key), int(port)


def _names(raw: str, key: str, pattern: re.Pattern[str]) -> tuple[str, ...]:
    names = tuple(n.strip() for n in raw.split(",") if n.strip())
    for n in names:
        if not pattern.fullmatch(n):
            raise WatchdogConfigError(f"{key}: invalid name {n!r}")
    return names


@dataclass(frozen=True)
class WatchdogConfig:
    """Every host watchdog setting, validated."""

    state_dir: Path
    status_file: Path
    token_file: Path
    keyring_file: Path
    docker: Path
    compose_project: str
    compose_file: Path
    compose_env_file: Path
    services: tuple[str, ...]
    oneshot_services: tuple[str, ...]
    sync_service: str
    mesh_ip: str
    mesh_if: str
    machine_port: int
    operator_port: int
    netfilter_script: Path
    backup_status_file: Path
    backup_max_age_s: int
    heartbeat_max_age_s: int
    test_agent_container: str
    engine_check_enabled: bool
    engine_addr: tuple[str, int] | None
    mesh_mgmt_url: str
    alert_after: int
    realert_s: int
    snooze_s: int
    probe_timeout_s: int
    telegram_enabled: bool
    sync_enabled: bool
    telegram_bot_id: int
    approval_chat_id: int
    telegram_api_base: str

    @property
    def compose_argv(self) -> list[str]:
        """``docker compose`` with the project, file and image env of the stack (1.3, 11.4)."""
        return [str(self.docker), "compose", "-p", self.compose_project,
                "-f", str(self.compose_file), "--env-file", str(self.compose_env_file)]


def build_config(watchdog_values: Mapping[str, str],
                 reflex_values: Mapping[str, str]) -> WatchdogConfig:
    """Validate the two parsed files into a :class:`WatchdogConfig`."""
    unknown = sorted(k for k in watchdog_values if k not in DEFAULTS)
    if unknown:
        raise WatchdogConfigError(f"unknown watchdog setting(s): {', '.join(unknown)}")
    v = {**DEFAULTS, **watchdog_values}
    for key in ("REFLEX_TELEGRAM_BOT_ID", "REFLEX_TELEGRAM_APPROVAL_CHAT_ID",
                "REFLEX_TELEGRAM_API_BASE"):
        if not reflex_values.get(key):
            raise WatchdogConfigError(f"{key} missing from reflex.env")
    api_base = reflex_values["REFLEX_TELEGRAM_API_BASE"].rstrip("/")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?|http://127\.0\.0\.1:[0-9]{1,5}",
                        api_base):
        raise WatchdogConfigError("REFLEX_TELEGRAM_API_BASE must be an https origin "
                                  "(http only on 127.0.0.1, for tests)")
    project = v["WATCHDOG_COMPOSE_PROJECT"]
    if not SERVICE_RE.fullmatch(project):
        raise WatchdogConfigError("WATCHDOG_COMPOSE_PROJECT is not a valid project name")
    sync_service = v["WATCHDOG_SYNC_SERVICE"]
    if not SERVICE_RE.fullmatch(sync_service):
        raise WatchdogConfigError("WATCHDOG_SYNC_SERVICE is not a valid service name")
    mesh_if = v["WATCHDOG_MESH_IF"]
    if not IFACE_RE.fullmatch(mesh_if):
        raise WatchdogConfigError("WATCHDOG_MESH_IF is not an interface name")
    agent = v["WATCHDOG_TEST_AGENT_CONTAINER"]
    if agent and not CONTAINER_RE.fullmatch(agent):
        raise WatchdogConfigError("WATCHDOG_TEST_AGENT_CONTAINER is not a container name")
    alert_after = _int(v, "WATCHDOG_ALERT_AFTER", 1, 60)
    if not v["WATCHDOG_MESH_IP"]:
        raise WatchdogConfigError("WATCHDOG_MESH_IP is required (a site setting with no default)")
    engine_enabled = _flag(v, "WATCHDOG_ENGINE_CHECK_ENABLED")
    engine_addr = None
    if v["WATCHDOG_ENGINE_ADDR"]:
        engine_addr = _host_port(v["WATCHDOG_ENGINE_ADDR"], "WATCHDOG_ENGINE_ADDR")
    elif engine_enabled:
        raise WatchdogConfigError("WATCHDOG_ENGINE_ADDR is required when "
                                  "WATCHDOG_ENGINE_CHECK_ENABLED=1")
    mgmt_url = v["WATCHDOG_MESH_MGMT_URL"]
    if mgmt_url and not re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?", mgmt_url):
        raise WatchdogConfigError("WATCHDOG_MESH_MGMT_URL must be an https origin")
    return WatchdogConfig(
        state_dir=_abs_path(v, "WATCHDOG_STATE_DIR"),
        status_file=_abs_path(v, "WATCHDOG_STATUS_FILE"),
        token_file=_abs_path(v, "WATCHDOG_TOKEN_FILE"),
        keyring_file=_abs_path(v, "WATCHDOG_KEYRING_FILE"),
        docker=_abs_path(v, "WATCHDOG_DOCKER"),
        compose_project=project,
        compose_file=_abs_path(v, "WATCHDOG_COMPOSE_FILE"),
        compose_env_file=_abs_path(v, "WATCHDOG_COMPOSE_ENV_FILE"),
        services=_names(v["WATCHDOG_SERVICES"], "WATCHDOG_SERVICES", SERVICE_RE),
        oneshot_services=_names(v["WATCHDOG_ONESHOT_SERVICES"], "WATCHDOG_ONESHOT_SERVICES",
                                SERVICE_RE),
        sync_service=sync_service,
        mesh_ip=_ipv4(v["WATCHDOG_MESH_IP"], "WATCHDOG_MESH_IP"),
        mesh_if=mesh_if,
        machine_port=_int(v, "WATCHDOG_MACHINE_PORT", 1, 65535),
        operator_port=_int(v, "WATCHDOG_OPERATOR_PORT", 1, 65535),
        netfilter_script=_abs_path(v, "WATCHDOG_NETFILTER_SCRIPT"),
        backup_status_file=_abs_path(v, "WATCHDOG_BACKUP_STATUS_FILE"),
        backup_max_age_s=_int(v, "WATCHDOG_BACKUP_MAX_AGE_S", 3600, 30 * 86400),
        heartbeat_max_age_s=_int(v, "WATCHDOG_HEARTBEAT_MAX_AGE_S", 5, 3600),
        test_agent_container=agent,
        engine_check_enabled=engine_enabled,
        engine_addr=engine_addr,
        mesh_mgmt_url=mgmt_url.rstrip("/"),
        alert_after=alert_after,
        realert_s=_int(v, "WATCHDOG_REALERT_S", 300, 86400),
        snooze_s=_int(v, "WATCHDOG_SNOOZE_S", 300, 86400),
        probe_timeout_s=_int(v, "WATCHDOG_PROBE_TIMEOUT_S", 1, 20),
        telegram_enabled=_flag(v, "WATCHDOG_TELEGRAM_ENABLED"),
        sync_enabled=_flag(v, "WATCHDOG_SYNC_ENABLED"),
        telegram_bot_id=_int(reflex_values, "REFLEX_TELEGRAM_BOT_ID", 1, 10**12),
        approval_chat_id=_int(reflex_values, "REFLEX_TELEGRAM_APPROVAL_CHAT_ID",
                              -(10**13), 10**13),
        telegram_api_base=api_base,
    )


def load(watchdog_env: Path = WATCHDOG_ENV, reflex_env: Path = REFLEX_ENV) -> WatchdogConfig:
    """Read and validate both files."""
    return build_config(read_env_file(watchdog_env), read_env_file(reflex_env))
