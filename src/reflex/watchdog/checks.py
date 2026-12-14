"""The host watchdog's checks, each with an ID, a failure text and exact fix steps.

Standard library only (host module). Every system interaction goes through a
:class:`Probe`, so tests run each check against a fake.

Checks, in the order they run and are reported (root causes first):

| ID | What passes |
| --- | --- |
| ``mesh-wt0`` | ``ip -4 -o addr show dev <WATCHDOG_MESH_IF>`` lists ``inet <WATCHDOG_MESH_IP>/`` |
| ``netfilter`` | ``reflex-netfilter.sh check`` exits 0 (spec 1.7) |
| ``compose-<service>`` | each compose service running and healthy; one-shot ``migrate`` exited 0 |
| ``http-machine-mesh-livez`` / ``-healthz`` | ``GET`` on ``<WATCHDOG_MESH_IP>:8470`` answers 200 |
| ``http-machine-local-livez`` / ``-healthz`` | the same on ``127.0.0.1:8470`` |
| ``http-operator-local-livez`` / ``-healthz`` | the same on ``127.0.0.1:8472`` |
| ``worker-heartbeat`` | ``reflex.ops.healthcheck heartbeat`` in the worker exits 0 |
| ``backup-age`` | the backup status file says ``ok`` and ``finished_at`` is younger than 26 h |
| ``test-agent`` | the test agent container is running (skipped: "not deployed" until configured) |
| ``engine-listener`` | Phase 2, off by default: a TCP connect to ``WATCHDOG_ENGINE_ADDR`` succeeds |
"""

from __future__ import annotations

import datetime as dt
import http.client
import json
import os
import socket
import subprocess
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from reflex.watchdog.config import WatchdogConfig

H2: Final = "the Reflex host, as root"
COMPOSE: Final = ("docker compose -p reflex -f /opt/reflex/compose.yaml"
                  " --env-file /opt/reflex/image.env")
DETAIL_MAX: Final = 300


class ProbeError(RuntimeError):
    """A probe could not run (the message is safe to show: no secret is ever in it)."""


@dataclass(frozen=True)
class CommandResult:
    rc: int
    stdout: str
    stderr: str


class Probe:
    """Real system access. Tests replace it with a fake of the same shape."""

    def __init__(self, timeout_s: float) -> None:
        self.timeout_s = timeout_s

    def run(self, argv: Sequence[str], *, timeout: float | None = None,
            stdin: str | None = None) -> CommandResult:
        try:
            done = subprocess.run(list(argv), input=stdin, capture_output=True, text=True,
                                  timeout=timeout or self.timeout_s * 4, check=False,
                                  env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        except FileNotFoundError:
            raise ProbeError(f"{argv[0]} not found") from None
        except subprocess.TimeoutExpired:
            raise ProbeError(f"{Path(argv[0]).name} timed out") from None
        return CommandResult(done.returncode, done.stdout, done.stderr)

    def http_get(self, address: str, port: int, path: str, host_header: str) -> tuple[int, str]:
        """``(status, body prefix)``; raises :class:`ProbeError` on a transport failure."""
        conn = http.client.HTTPConnection(address, port, timeout=self.timeout_s)
        try:
            conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", host_header)
            conn.putheader("User-Agent", "reflex-watchdog")
            conn.endheaders()
            response = conn.getresponse()
            body = response.read(512).decode("utf-8", "replace")
            return response.status, body
        except (OSError, http.client.HTTPException) as exc:
            raise ProbeError(f"{type(exc).__name__}") from None
        finally:
            conn.close()

    def tcp_connect(self, address: str, port: int) -> None:
        try:
            with socket.create_connection((address, port), timeout=self.timeout_s):
                pass
        except OSError as exc:
            raise ProbeError(f"{type(exc).__name__}") from None

    def read_text(self, path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ProbeError(f"{type(exc).__name__}") from None

    def mtime(self, path: Path) -> float | None:
        try:
            return os.stat(path).st_mtime
        except OSError:
            return None

    def now(self) -> float:
        return time.time()


@dataclass(frozen=True)
class CheckResult:
    check_id: str
    title: str
    ok: bool
    detail: str
    fix: tuple[str, ...]
    skipped: bool = False


def _short(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= DETAIL_MAX else text[: DETAIL_MAX - 1] + "…"


# --------------------------------------------------------------------------
# Fix steps (exact commands with the host)
# --------------------------------------------------------------------------
def fix_compose(service: str) -> tuple[str, ...]:
    return (
        f"On {H2}: see its state: {COMPOSE} ps --all {service}",
        f"Read its last log lines: {COMPOSE} logs --tail 100 {service}",
        "Restart the stack the supported way: systemctl restart reflex-compose.service",
        f"Confirm every service is running and healthy (migrate exited 0): {COMPOSE} ps --all",
    )


def fix_http(port: int, address: str, host_header: str, service: str, path: str) -> tuple[str, ...]:
    steps = [
        f"On {H2}: curl -sS -m 5 -H 'Host: {host_header}' http://{address}:{port}{path}",
        f"Check the service: {COMPOSE} ps {service}; then {COMPOSE} logs --tail 100 {service}",
    ]
    if path == "/healthz":
        steps.append(f"Find the degraded reason: {COMPOSE} exec -T reflex-worker reflex status "
                     "(scheduler_last_tick_at older than 60 s: worker logs; integrity_failed "
                     "true: runbook 12.5, never clear it by hand; last_backup_at old: see "
                     "backup-age)")
    if address != "127.0.0.1":
        steps.append(f"Mesh publish only: ip -4 addr show must list {address}, "
                     f"and ss -tln 'sport = :{port}' must list {address}:{port}")
    steps.append("If the service is down or stuck: systemctl restart reflex-compose.service")
    return tuple(steps)


FIX_HEARTBEAT: Final = (
    f"On {H2}: {COMPOSE} logs --tail 100 reflex-worker",
    f"Check the worker's own health: {COMPOSE} ps reflex-worker",
    f"Restart only the worker: {COMPOSE} restart reflex-worker",
    "If it does not come back healthy within 60 s: systemctl restart reflex-compose.service",
)

def fix_mesh(cfg: WatchdogConfig) -> tuple[str, ...]:
    mgmt = cfg.mesh_mgmt_url or "<your mesh management URL>"
    return (
        f"On {H2}: netbird status (Management and Signal must be Connected)",
        f"ip -4 addr show dev {cfg.mesh_if} (must list {cfg.mesh_ip})",
        "Before any mesh restart confirm management answers: "
        f"curl -sS -o /dev/null -w '%{{http_code}}\\n' {mgmt} (expect 200); "
        "never restart the mesh client while management is unreachable",
        f"Only then: systemctl restart netbird, and wait for {cfg.mesh_if} to show {cfg.mesh_ip}",
        f"Then re-publish {cfg.machine_port} on the mesh: systemctl restart reflex-compose.service",
    )

FIX_NETFILTER: Final = (
    f"On {H2}: /usr/local/sbin/reflex-netfilter.sh apply",
    "Confirm: /usr/local/sbin/reflex-netfilter.sh check && echo rules-present",
    "Make sure CSF re-applies them after csf -r: grep -F csfpost-reflex.sh /etc/csf/csfpost.sh "
    "(one line; deploy.sh step 6 adds it)",
)


def fix_backup(status_file: Path) -> tuple[str, ...]:
    return (
        f"On {H2}: cat {status_file} (ok, finished_at, error)",
        f"Read the backup service log: {COMPOSE} logs --tail 100 reflex-backup",
        f"Run one backup now: {COMPOSE} exec -T reflex-backup reflex-backup --run-once",
        "Free space where backups go: df -h /var/backups/reflex",
    )


def fix_test_agent(container: str) -> tuple[str, ...]:
    return (
        f"On {H2}: docker ps -a --filter name={container}",
        f"Read its log: docker logs --tail 100 {container}",
        "Start it again: docker compose -p reflex-test-agent -f "
        "/opt/reflex-test-agent/compose.yaml up -d",
    )


def fix_engine(cfg: WatchdogConfig, address: str, port: int) -> tuple[str, ...]:
    mgmt = cfg.mesh_mgmt_url or "your mesh management console"
    return (
        "On the n8n host, as root: systemctl status nginx --no-pager; nginx -t",
        f"Still on the n8n host: ss -tln 'sport = :{port}' (must list {address}:{port})",
        f"From the Reflex host: nc -vz -w 5 {address} {port}",
        f"The mesh policy that lets the Reflex host reach {address}:{port} must be enabled "
        f"({mgmt}, Access Control > Policies)",
    )


# --------------------------------------------------------------------------
# Individual checks
# --------------------------------------------------------------------------
def check_mesh(cfg: WatchdogConfig, probe: Probe) -> CheckResult:
    title = f"Mesh address {cfg.mesh_ip} on {cfg.mesh_if}"
    try:
        out = probe.run(["ip", "-4", "-o", "addr", "show", "dev", cfg.mesh_if])
    except ProbeError as exc:
        return CheckResult("mesh-wt0", title, False, f"ip failed: {exc}", fix_mesh(cfg))
    if out.rc == 0 and f"inet {cfg.mesh_ip}/" in out.stdout:
        return CheckResult("mesh-wt0", title, True, "present", fix_mesh(cfg))
    why = _short(out.stderr) if out.rc != 0 else "address not on the interface"
    return CheckResult("mesh-wt0", title, False,
                       f"{cfg.mesh_if} does not carry {cfg.mesh_ip}: {why}", fix_mesh(cfg))


def check_netfilter(cfg: WatchdogConfig, probe: Probe) -> CheckResult:
    title = "Reflex packet filter rules (DOCKER-USER, INPUT)"
    try:
        out = probe.run([str(cfg.netfilter_script), "check"])
    except ProbeError as exc:
        return CheckResult("netfilter", title, False, f"check could not run: {exc}", FIX_NETFILTER)
    if out.rc == 0:
        return CheckResult("netfilter", title, True, "present", FIX_NETFILTER)
    why = _short(out.stderr) or "rule missing"
    return CheckResult("netfilter", title, False, f"reflex-netfilter.sh check exit {out.rc}: {why}",
                       FIX_NETFILTER)


def compose_rows(cfg: WatchdogConfig, probe: Probe) -> list[dict[str, Any]]:
    out = probe.run([*cfg.compose_argv, "ps", "--all", "--format", "json"])
    if out.rc != 0:
        raise ProbeError(f"docker compose ps exit {out.rc}: {_short(out.stderr)}")
    text = out.stdout.strip()
    try:
        if text.startswith("["):
            rows = json.loads(text)
        else:
            rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    except ValueError:
        raise ProbeError("docker compose ps output is not JSON") from None
    return [r for r in rows if isinstance(r, dict)]


def check_compose(cfg: WatchdogConfig, probe: Probe) -> list[CheckResult]:
    names = [*cfg.services, *cfg.oneshot_services]
    try:
        rows = {r.get("Service"): r for r in compose_rows(cfg, probe)}
        error = None
    except ProbeError as exc:
        rows, error = {}, str(exc)
    results = []
    for svc in names:
        title = f"Compose service {svc}"
        fix = fix_compose(svc)
        cid = f"compose-{svc}"
        if error is not None:
            results.append(CheckResult(cid, title, False, error, fix))
            continue
        row = rows.get(svc)
        if row is None:
            results.append(CheckResult(cid, title, False, "no container (stack not running?)", fix))
            continue
        state, health = row.get("State"), row.get("Health") or ""
        if svc in cfg.oneshot_services:
            try:
                code = int(row.get("ExitCode", 1))
            except (TypeError, ValueError):
                code = 1
            ok = state == "exited" and code == 0
            detail = "exited 0" if ok else f"state {state}, exit code {row.get('ExitCode')}"
        else:
            ok = state == "running" and health == "healthy"
            detail = "running, healthy" if ok else f"state {state}, health {health or 'none'}"
        results.append(CheckResult(cid, title, ok, detail, fix))
    return results


def _http(check_id: str, title: str, probe: Probe, address: str, port: int, path: str,
          host_header: str, service: str) -> CheckResult:
    fix = fix_http(port, address, host_header, service, path)
    url = f"http://{address}:{port}{path}"
    try:
        status, body = probe.http_get(address, port, path, host_header)
    except ProbeError as exc:
        return CheckResult(check_id, title, False, f"GET {url}: no answer ({exc})", fix)
    if status == 200:
        return CheckResult(check_id, title, True, "200", fix)
    return CheckResult(check_id, title, False, f"GET {url}: HTTP {status} {_short(body)}", fix)


def check_http(cfg: WatchdogConfig, probe: Probe) -> list[CheckResult]:
    m, o = cfg.machine_port, cfg.operator_port
    targets = [
        ("http-machine-mesh", "Machine API on the mesh", cfg.mesh_ip, m, f"{cfg.mesh_ip}:{m}",
         "reflex-machine"),
        ("http-machine-local", "Machine API on loopback", "127.0.0.1", m, f"127.0.0.1:{m}",
         "reflex-machine"),
        ("http-operator-local", "Operator app on loopback", "127.0.0.1", o, f"localhost:{o}",
         "reflex-operator"),
    ]
    results = []
    for prefix, label, address, port, host_header, service in targets:
        for path in ("/livez", "/healthz"):
            results.append(_http(f"{prefix}{path.replace('/', '-')}", f"{label} {path}", probe,
                                 address, port, path, host_header, service))
    return results


def check_heartbeat(cfg: WatchdogConfig, probe: Probe) -> CheckResult:
    title = "Worker heartbeat"
    argv = [*cfg.compose_argv, "exec", "-T", "reflex-worker", "python", "-I", "-m",
            "reflex.ops.healthcheck", "heartbeat", "--file", "/run/reflex/heartbeat",
            "--max-age", str(cfg.heartbeat_max_age_s)]
    try:
        out = probe.run(argv)
    except ProbeError as exc:
        return CheckResult("worker-heartbeat", title, False, f"could not ask the worker: {exc}",
                           FIX_HEARTBEAT)
    if out.rc == 0:
        return CheckResult("worker-heartbeat", title, True, "fresh", FIX_HEARTBEAT)
    why = _short(out.stdout + " " + out.stderr) or f"exit {out.rc}"
    return CheckResult("worker-heartbeat", title, False,
                       f"heartbeat older than {cfg.heartbeat_max_age_s} s or missing: {why}",
                       FIX_HEARTBEAT)


def parse_ts(value: Any) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.timestamp()


def check_backup(cfg: WatchdogConfig, probe: Probe) -> CheckResult:
    title = "Last backup younger than 26 h"
    path = cfg.backup_status_file
    fix = fix_backup(path)
    now = probe.now()
    hours = cfg.backup_max_age_s / 3600
    try:
        status = json.loads(probe.read_text(path))
    except ProbeError:
        # No status yet: a fresh deployment is not failing during its first 26 h (A-23).
        born = probe.mtime(path.parent)
        if born is not None and now - born <= cfg.backup_max_age_s:
            return CheckResult("backup-age", title, True, "no backup yet (deployment is new)", fix)
        return CheckResult("backup-age", title, False, f"no backup status file at {path}", fix)
    except ValueError:
        return CheckResult("backup-age", title, False, f"{path} is not JSON", fix)
    if not isinstance(status, dict):
        return CheckResult("backup-age", title, False, f"{path} is not a JSON object", fix)
    finished = parse_ts(status.get("finished_at"))
    if status.get("ok") is not True:
        err = status.get("error")
        why = _short(str(err)) if err else "no error text"
        return CheckResult("backup-age", title, False, f"last backup run failed ({why})", fix)
    if finished is None:
        return CheckResult("backup-age", title, False, "backup status has no finished_at", fix)
    age = now - finished
    if age > cfg.backup_max_age_s:
        return CheckResult(
            "backup-age", title, False,
            f"last successful backup is {age / 3600:.1f} h old (limit {hours:.0f} h)", fix)
    return CheckResult("backup-age", title, True, f"{age / 3600:.1f} h old", fix)


def check_test_agent(cfg: WatchdogConfig, probe: Probe) -> CheckResult:
    title = "Test agent container"
    name = cfg.test_agent_container
    if not name:
        return CheckResult("test-agent", title, True, "not deployed", (), skipped=True)
    fix = fix_test_agent(name)
    try:
        out = probe.run([str(cfg.docker), "inspect", "--format", "{{.State.Running}}", name])
    except ProbeError as exc:
        return CheckResult("test-agent", title, False, f"docker inspect failed: {exc}", fix)
    if out.rc == 0 and out.stdout.strip() == "true":
        return CheckResult("test-agent", title, True, "running", fix)
    why = "not running" if out.rc == 0 else _short(out.stderr) or f"exit {out.rc}"
    return CheckResult("test-agent", title, False, f"{name}: {why}", fix)


def check_engine(cfg: WatchdogConfig, probe: Probe) -> CheckResult | None:
    if not cfg.engine_check_enabled or cfg.engine_addr is None:
        return None
    address, port = cfg.engine_addr
    title = f"n8n engine listener {address}:{port} reachable from the Reflex host"
    fix = fix_engine(cfg, address, port)
    try:
        probe.tcp_connect(address, port)
    except ProbeError as exc:
        return CheckResult("engine-listener", title, False, f"TCP connect failed ({exc})", fix)
    return CheckResult("engine-listener", title, True, "connect ok", fix)


def run_checks(cfg: WatchdogConfig, probe: Probe,
               only: Iterable[str] | None = None) -> list[CheckResult]:
    """Run every check (or only the IDs in ``only``, plus nothing else) in report order."""
    wanted = None if only is None else set(only)

    def want(*ids: str) -> bool:
        return wanted is None or any(i in wanted for i in ids)

    results: list[CheckResult] = []
    if want("mesh-wt0"):
        results.append(check_mesh(cfg, probe))
    if want("netfilter"):
        results.append(check_netfilter(cfg, probe))
    compose_ids = [f"compose-{s}" for s in (*cfg.services, *cfg.oneshot_services)]
    if want(*compose_ids):
        results.extend(check_compose(cfg, probe))
    http_ids = [f"{p}-{e}" for p in ("http-machine-mesh", "http-machine-local",
                                     "http-operator-local") for e in ("livez", "healthz")]
    if want(*http_ids):
        results.extend(check_http(cfg, probe))
    if want("worker-heartbeat"):
        results.append(check_heartbeat(cfg, probe))
    if want("backup-age"):
        results.append(check_backup(cfg, probe))
    if want("test-agent"):
        results.append(check_test_agent(cfg, probe))
    if want("engine-listener"):
        engine = check_engine(cfg, probe)
        if engine is not None:
            results.append(engine)
    if wanted is not None:
        results = [r for r in results if r.check_id in wanted]
    return results
