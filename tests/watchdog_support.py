"""Fakes for the uptime watchdog tests (erratum E-04, WP-29)."""

from __future__ import annotations

import json
import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from reflex.crypto.keyring import KeyRing
from reflex.crypto.keyring import parse as parse_ring
from reflex.watchdog import config as config_mod
from reflex.watchdog.checks import CommandResult, ProbeError

CHAT_ID = 1000000002
BOT_ID = 1000000001
REFLEX_ENV = {
    "REFLEX_TELEGRAM_BOT_ID": str(BOT_ID),
    "REFLEX_TELEGRAM_APPROVAL_CHAT_ID": str(CHAT_ID),
    "REFLEX_TELEGRAM_API_BASE": "https://api.telegram.org",
}
SERVICES = ("db", "reflex-machine", "reflex-operator", "reflex-worker", "reflex-backup")


def ring_text(*kids: str, active: str | None = None) -> str:
    kids = kids or ("k1",)
    entries = ";".join(f"{k}={secrets.token_urlsafe(32)}" for k in kids)
    return f"v1;active={active or kids[0]};{entries}"


def make_ring(*kids: str, active: str | None = None) -> KeyRing:
    return parse_ring(ring_text(*kids, active=active))


def make_config(tmp: Path, **overrides: str) -> config_mod.WatchdogConfig:
    state_dir = tmp / "state"
    state_dir.mkdir(mode=0o700, exist_ok=True)
    status_dir = tmp / "status"
    status_dir.mkdir(exist_ok=True)
    values = {
        "WATCHDOG_STATE_DIR": str(state_dir),
        "WATCHDOG_STATUS_FILE": str(status_dir / "status.json"),
        "WATCHDOG_TOKEN_FILE": str(tmp / "telegram_bot_token"),
        "WATCHDOG_KEYRING_FILE": str(tmp / "rollback_token_keyring"),
        "WATCHDOG_BACKUP_STATUS_FILE": str(tmp / "backup" / "backup-status.json"),
        "WATCHDOG_MESH_IP": "100.64.0.10",  # a site setting (watchdog.env)
        **overrides,
    }
    return config_mod.build_config(values, REFLEX_ENV)


def compose_ps(states: dict[str, tuple[str, str]] | None = None, *, migrate_exit: int = 0) -> str:
    """``docker compose ps --format json`` lines: every service healthy unless overridden."""
    rows = []
    for svc in SERVICES:
        state, health = (states or {}).get(svc, ("running", "healthy"))
        rows.append({"Service": svc, "State": state, "Health": health, "ExitCode": 0})
    rows.append({"Service": "migrate", "State": "exited", "Health": "", "ExitCode": migrate_exit})
    return "\n".join(json.dumps(r) for r in rows) + "\n"


@dataclass
class FakeProbe:
    """Every system interaction answered from fields; ``calls`` records the argv seen."""

    now_s: float = 1_800_000_000.0
    mesh_ok: bool = True
    netfilter_rc: int = 0
    compose_out: str = field(default_factory=compose_ps)
    compose_rc: int = 0
    heartbeat_rc: int = 0
    http: dict[tuple[str, int, str], Any] = field(default_factory=dict)  # value: status or error
    tcp_error: str | None = None
    files: dict[str, str] = field(default_factory=dict)
    mtimes: dict[str, float] = field(default_factory=dict)
    agent_running: str | None = "true"
    calls: list[list[str]] = field(default_factory=list)
    http_calls: list[tuple[str, int, str, str]] = field(default_factory=list)

    def run(self, argv: Sequence[str], *, timeout: float | None = None,
            stdin: str | None = None) -> CommandResult:
        argv = list(argv)
        self.calls.append(argv)
        if argv[0] == "ip":
            if self.mesh_ok:
                return CommandResult(0, "5: wt0    inet 100.64.0.10/16 brd ... \n", "")
            return CommandResult(0, "", "")
        if argv[-1] == "check" and argv[0].endswith("reflex-netfilter.sh"):
            return CommandResult(self.netfilter_rc, "", "iptables: Bad rule" if self.netfilter_rc
                                 else "")
        if "ps" in argv and "compose" in argv:
            return CommandResult(self.compose_rc, self.compose_out,
                                 "" if self.compose_rc == 0 else "Cannot connect to daemon")
        if "reflex.ops.healthcheck" in argv:
            return CommandResult(self.heartbeat_rc, "",
                                 "" if self.heartbeat_rc == 0 else "heartbeat 95 s old")
        if argv[1:2] == ["inspect"]:
            if self.agent_running is None:
                return CommandResult(1, "", "Error: No such object: reflex-test-agent")
            return CommandResult(0, self.agent_running + "\n", "")
        raise AssertionError(f"unexpected command {argv}")

    def http_get(self, address: str, port: int, path: str, host_header: str) -> tuple[int, str]:
        self.http_calls.append((address, port, path, host_header))
        value = self.http.get((address, port, path), 200)
        if isinstance(value, str):
            raise ProbeError(value)
        return value, '{"status":"x"}'

    def tcp_connect(self, address: str, port: int) -> None:
        if self.tcp_error:
            raise ProbeError(self.tcp_error)

    def read_text(self, path: Path) -> str:
        if str(path) not in self.files:
            raise ProbeError("FileNotFoundError")
        return self.files[str(path)]

    def mtime(self, path: Path) -> float | None:
        return self.mtimes.get(str(path))

    def now(self) -> float:
        return self.now_s
