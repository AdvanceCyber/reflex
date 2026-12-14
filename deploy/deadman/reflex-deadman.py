#!/usr/bin/python3 -I
"""reflex-deadman: the off-host dead-man check of the Reflex host and its watchdog (erratum E-04).

Installed on a second host (the dead-man host) as /usr/local/sbin/reflex-deadman
(root:root 0750) and run every 5 min by reflex-deadman.timer. Standard library only.

Why SSH and not 8470: the 8470 surface admits only the n8n host (spec 1.6
policy, 1.7 REFLEX-8470 chain), and its /livez and /healthz bodies may carry
nothing but up or down (5.8.2). The narrowest read that needs no new firewall
opening is SSH over the mesh, as a dedicated user on the Reflex host whose only
key is restricted to the dead-man host's mesh address and forced to print the
watchdog's public status file (deploy/reflex-host/install-deadman-access.sh). An
HTTP /livez probe stays available for when a policy admits the dead-man host
(DEADMAN_LIVEZ_URL, empty by default).

Checks, in order (a later one is skipped when an earlier one fails):

| ID | Passes when |
| --- | --- |
| reflex-mesh-ssh | TCP connect to DEADMAN_REFLEX_MESH_IP:DEADMAN_SSH_PORT over the mesh |
| reflex-watchdog-status | the forced command returns the watchdog status JSON |
| reflex-watchdog-fresh | its last_run_at is at most DEADMAN_MAX_AGE_S old (default 300 s) |
| reflex-watchdog-telegram | the Reflex host reports no alert it failed to deliver to Telegram |
| reflex-livez | optional: GET DEADMAN_LIVEZ_URL answers 200 |

Alerts go straight to the Telegram Bot API (erratum E-08): an HTTPS POST to
api.telegram.org/bot<token>/sendMessage with the dead-man bot, whose token
and the operator's chat id render-notify.sh writes to DEADMAN_NOTIFY_CONFIG
(/etc/reflex-deadman/notify.env, root 0600) from the vault. First alert after
DEADMAN_ALERT_AFTER consecutive failures (default 2, so 10 min), repeats at
most every DEADMAN_REALERT_S (default 1 h), one "RECOVERED" when it passes
again. A send counts only on HTTP 200 with ok:true and a message_id; an
undelivered alert is retried on the next run. The token never reaches argv,
a log line or exception text. No buttons on this path.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CONFIG = Path("/etc/reflex-deadman/deadman.env")
DEFAULTS = {
    "DEADMAN_REFLEX_MESH_IP": "",
    "DEADMAN_SSH_PORT": "22",
    "DEADMAN_SSH_USER": "reflex-deadman",
    "DEADMAN_SSH_KEY": "/etc/reflex-deadman/id_ed25519",
    "DEADMAN_KNOWN_HOSTS": "/etc/reflex-deadman/known_hosts",
    "DEADMAN_LIVEZ_URL": "",
    "DEADMAN_MAX_AGE_S": "300",
    "DEADMAN_ALERT_AFTER": "2",
    "DEADMAN_REALERT_S": "3600",
    "DEADMAN_NOTIFY_CONFIG": "/etc/reflex-deadman/notify.env",
    "DEADMAN_TELEGRAM_BOT_ID": "",
    "DEADMAN_STATE_DIR": "/var/lib/reflex-deadman",
    "DEADMAN_TIMEOUT_S": "10",
}
TELEGRAM_API = "https://api.telegram.org"
TOKEN_RE = re.compile(r"([0-9]{1,20}):[A-Za-z0-9_-]{30,}")
CHAT_ID_RE = re.compile(r"-?[0-9]{1,20}")
MAX_TEXT = 4000
H2 = "On the Reflex host, as root"
ON_C2 = "On the dead-man host, as root"


class DeadmanConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Config:
    mesh_ip: str
    ssh_port: int
    ssh_user: str
    ssh_key: Path
    known_hosts: Path
    livez_url: str
    max_age_s: int
    alert_after: int
    realert_s: int
    notify_config: Path
    telegram_bot_id: int
    state_dir: Path
    timeout_s: int


def parse_env(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Z][A-Z0-9_]*", key.strip()):
            raise DeadmanConfigError(f"line {number}: not KEY=VALUE")
        out[key.strip()] = value.strip()
    return out


def build_config(values: Mapping[str, str]) -> Config:
    unknown = sorted(k for k in values if k not in DEFAULTS)
    if unknown:
        raise DeadmanConfigError(f"unknown setting(s): {', '.join(unknown)}")
    v = {**DEFAULTS, **values}

    def num(key: str, lo: int, high: int) -> int:
        if not re.fullmatch(r"[0-9]{1,12}", v[key]) or not lo <= int(v[key]) <= high:
            raise DeadmanConfigError(f"{key} must be an integer in {lo}..{high}")
        return int(v[key])

    def path(key: str) -> Path:
        if not v[key].startswith("/"):
            raise DeadmanConfigError(f"{key} must be an absolute path")
        return Path(v[key])

    if not re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", v["DEADMAN_REFLEX_MESH_IP"]):
        raise DeadmanConfigError("DEADMAN_REFLEX_MESH_IP must be an IPv4 address")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", v["DEADMAN_SSH_USER"]):
        raise DeadmanConfigError("DEADMAN_SSH_USER is not a user name")
    url = v["DEADMAN_LIVEZ_URL"]
    if url and not re.fullmatch(r"http://[0-9.]+:[0-9]{1,5}/livez", url):
        raise DeadmanConfigError("DEADMAN_LIVEZ_URL must be empty or http://<ip>:<port>/livez")
    return Config(
        mesh_ip=v["DEADMAN_REFLEX_MESH_IP"], ssh_port=num("DEADMAN_SSH_PORT", 1, 65535),
        ssh_user=v["DEADMAN_SSH_USER"], ssh_key=path("DEADMAN_SSH_KEY"),
        known_hosts=path("DEADMAN_KNOWN_HOSTS"), livez_url=url,
        max_age_s=num("DEADMAN_MAX_AGE_S", 60, 86400),
        alert_after=num("DEADMAN_ALERT_AFTER", 1, 50),
        realert_s=num("DEADMAN_REALERT_S", 300, 86400),
        notify_config=path("DEADMAN_NOTIFY_CONFIG"),
        telegram_bot_id=num("DEADMAN_TELEGRAM_BOT_ID", 1, 999_999_999_999),
        state_dir=path("DEADMAN_STATE_DIR"), timeout_s=num("DEADMAN_TIMEOUT_S", 2, 60))


# --------------------------------------------------------------------------
# Probes (injectable)
# --------------------------------------------------------------------------
class Probe:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    def tcp(self, host: str, port: int) -> str | None:
        try:
            with socket.create_connection((host, port), timeout=self.cfg.timeout_s):
                return None
        except OSError as exc:
            return type(exc).__name__

    def status(self) -> tuple[str | None, str]:
        """``(error, stdout)`` of the forced command over SSH."""
        c = self.cfg
        argv = ["ssh", "-i", str(c.ssh_key), "-p", str(c.ssh_port), "-o", "BatchMode=yes",
                "-o", "IdentitiesOnly=yes", "-o", f"UserKnownHostsFile={c.known_hosts}",
                "-o", "StrictHostKeyChecking=yes", "-o", f"ConnectTimeout={c.timeout_s}",
                "-o", "LogLevel=ERROR", f"{c.ssh_user}@{c.mesh_ip}", "status"]
        try:
            done = subprocess.run(argv, capture_output=True, text=True, check=False,
                                  timeout=c.timeout_s * 3, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return type(exc).__name__, ""
        if done.returncode != 0:
            return f"ssh exit {done.returncode}: {' '.join(done.stderr.split())[:200]}", ""
        return None, done.stdout

    def livez(self, url: str) -> str | None:
        try:
            with urllib.request.urlopen(url, timeout=self.cfg.timeout_s) as response:
                return None if response.status == 200 else f"HTTP {response.status}"
        except urllib.error.HTTPError as exc:
            return f"HTTP {exc.code}"
        except (urllib.error.URLError, OSError) as exc:
            return type(exc).__name__


@dataclass(frozen=True)
class Result:
    check_id: str
    ok: bool
    problem: str
    fix: tuple[str, ...]


def fix_mesh(cfg: Config) -> tuple[str, ...]:
    return (
        f"{ON_C2}: netbird status -d (peer {cfg.mesh_ip} must be Connected)",
        f"Still on the dead-man host: ping -c 3 {cfg.mesh_ip}",
        "Is the Reflex host up at all: ssh to its public address and run uptime",
        "If it does not answer: check the VM's state in your provider's console",
        f"{H2}: netbird status; ip -4 addr show (must list {cfg.mesh_ip})",
    )


def fix_status(cfg: Config) -> tuple[str, ...]:
    return (
        f"{ON_C2}: ssh -i {cfg.ssh_key} -p {cfg.ssh_port} -o UserKnownHostsFile={cfg.known_hosts} "
        f"{cfg.ssh_user}@{cfg.mesh_ip} (prints the status JSON or the error)",
        f"{H2}: ls -l /var/lib/reflex-watchdog-status/status.json; id {cfg.ssh_user}",
        f"Still on the Reflex host: sshd -T | grep -iE 'allowusers|allowgroups' "
        f"(must admit {cfg.ssh_user})",
        "Re-install the key: deploy/reflex-host/install-deadman-access.sh <dead-man key.pub> "
        "(prints what it set)",
    )


FIX_FRESH = (
    f"{H2}: systemctl status reflex-watchdog.timer reflex-watchdog.service --no-pager",
    "Read its last runs: journalctl -u reflex-watchdog -n 50 --no-pager",
    "Run it now: systemctl start reflex-watchdog.service; then cat "
    "/var/lib/reflex-watchdog-status/status.json",
    "If the timer is off: systemctl enable --now reflex-watchdog.timer",
)


def fix_telegram(failing: Sequence[str]) -> tuple[str, ...]:
    now_failing = ", ".join(failing) if failing else "none reported"
    return (
        f"Reflex host checks failing right now: {now_failing}",
        f"{H2}: journalctl -u reflex-watchdog -n 50 --no-pager | grep telegram_send_failed",
        "Token file present: test -s /opt/reflex/secrets/worker/telegram_bot_token && echo present",
        "Egress to Telegram: curl -sS -m 10 -o /dev/null -w '%{http_code}\\n' "
        "https://api.telegram.org (expect 200 or 302)",
    )


def fix_livez(url: str) -> tuple[str, ...]:
    return (
        f"{ON_C2}: curl -sS -m 10 {url}",
        f"{H2}: docker compose -p reflex -f /opt/reflex/compose.yaml --env-file "
        "/opt/reflex/image.env ps reflex-machine",
        "Still on the Reflex host: systemctl restart reflex-compose.service if reflex-machine "
        "is not healthy",
    )


def parse_ts(value: Any) -> float | None:
    if not isinstance(value, str) or not value.endswith("Z"):
        return None
    try:
        return dt.datetime.fromisoformat(value[:-1] + "+00:00").timestamp()
    except ValueError:
        return None


def run_checks(cfg: Config, probe: Probe, now: float) -> list[Result]:
    results: list[Result] = []
    err = probe.tcp(cfg.mesh_ip, cfg.ssh_port)
    if err is not None:
        results.append(Result("reflex-mesh-ssh", False,
                              f"Reflex host {cfg.mesh_ip}:{cfg.ssh_port} unreachable over the mesh ({err})",
                              fix_mesh(cfg)))
    else:
        results.append(Result("reflex-mesh-ssh", True, "", ()))
        err, out = probe.status()
        status: Any = None
        if err is None:
            try:
                status = json.loads(out)
            except ValueError:
                err = "status is not JSON"
            else:
                if not isinstance(status, dict):
                    err = "status is not a JSON object"
        if err is not None:
            results.append(Result("reflex-watchdog-status", False,
                                  f"cannot read the Reflex watchdog status ({err})", fix_status(cfg)))
        else:
            results.append(Result("reflex-watchdog-status", True, "", ()))
            last = parse_ts(status.get("last_run_at"))
            if last is None or now - last > cfg.max_age_s:
                age = "never" if last is None else f"{int(now - last)} s ago"
                results.append(Result("reflex-watchdog-fresh", False,
                                      f"the Reflex watchdog last ran {age} (limit {cfg.max_age_s} s)",
                                      FIX_FRESH))
            else:
                results.append(Result("reflex-watchdog-fresh", True, "", ()))
                undelivered = [str(x) for x in status.get("undelivered") or []]
                failing = [str(x) for x in status.get("failing") or []]
                if undelivered:
                    results.append(Result(
                        "reflex-watchdog-telegram", False,
                        "the Reflex watchdog could not deliver its alert(s) for: "
                        + ", ".join(undelivered), fix_telegram(failing)))
                else:
                    results.append(Result("reflex-watchdog-telegram", True, "", ()))
    if cfg.livez_url:
        err = probe.livez(cfg.livez_url)
        results.append(Result("reflex-livez", err is None,
                              "" if err is None else f"GET {cfg.livez_url}: {err}",
                              fix_livez(cfg.livez_url)))
    return results


# --------------------------------------------------------------------------
# State, rate limit and notification
# --------------------------------------------------------------------------
def load_state(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"checks": {}}
    return data if isinstance(data, dict) and isinstance(data.get("checks"), dict) else {
        "checks": {}}


def save_state(path: Path, state: Mapping[str, Any]) -> None:
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, (json.dumps(state, indent=1, sort_keys=True) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def decide(entry: Mapping[str, Any], ok: bool, now: float, cfg: Config) -> tuple[dict, str]:
    """``(new entry, action)``; action is ``none``, ``alert`` or ``resolved``."""
    e = {"failures": 0, "alerted": False, "last_alert_at": None, "undelivered": False,
         "first_failed_at": None, **entry}
    if ok:
        action = "resolved" if e["alerted"] else "none"
        return {"failures": 0, "alerted": False, "last_alert_at": None, "undelivered": False,
                "first_failed_at": None}, action
    e["failures"] += 1
    if e["first_failed_at"] is None:
        e["first_failed_at"] = now
    if not e["alerted"]:
        return e, ("alert" if e["failures"] >= cfg.alert_after else "none")
    if e["undelivered"] or e["last_alert_at"] is None or now - e["last_alert_at"] >= cfg.realert_s:
        return e, "alert"
    return e, "none"


Notifier = Callable[[str, str, str], bool]


class NotifyError(RuntimeError):
    """A send failed; the text is safe to log (never the token, never the URL)."""


def redact(text: str, token: str = "") -> str:
    """``text`` without the token, any token-shaped string or any bot URL path."""
    if token:
        text = text.replace(token, "<redacted>")
    text = TOKEN_RE.sub("<redacted>", text)
    return re.sub(r"/bot[^/\s]*", "/bot<redacted>", text)


def read_notify_config(path: Path, expected_bot_id: int) -> tuple[str, str]:
    """``(token, chat_id)`` from notify.env; refuses a token of another bot."""
    try:
        values = parse_env(path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError) as exc:
        raise NotifyError(f"{path} unreadable ({type(exc).__name__})") from None
    except DeadmanConfigError as exc:
        raise NotifyError(f"{path}: {redact(str(exc))}") from None
    token = values.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = values.get("TELEGRAM_CHAT_ID", "")
    m = TOKEN_RE.fullmatch(token)
    if m is None:
        raise NotifyError(f"{path}: TELEGRAM_BOT_TOKEN missing or malformed")
    if int(m.group(1)) != expected_bot_id:
        raise NotifyError(f"{path}: token belongs to another bot (not {expected_bot_id})")
    if not CHAT_ID_RE.fullmatch(chat_id):
        raise NotifyError(f"{path}: TELEGRAM_CHAT_ID missing or malformed")
    return token, chat_id


Opener = Callable[..., Any]


def send_telegram(token: str, chat_id: str, text: str, timeout_s: float, *,
                  opener: Opener = urllib.request.urlopen) -> int:
    """POST sendMessage; returns Telegram's message_id or raises :class:`NotifyError`."""
    body = {"chat_id": int(chat_id), "text": text[:MAX_TEXT],
            "disable_web_page_preview": True}
    request = urllib.request.Request(
        f"{TELEGRAM_API}/bot{token}/sendMessage", data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with opener(request, timeout=timeout_s) as response:
            status = getattr(response, "status", None)
            raw = response.read(65536)
    except urllib.error.HTTPError as exc:
        description = ""
        try:
            description = str(json.loads(exc.read(4096).decode("utf-8")).get("description", ""))
        except (ValueError, OSError, AttributeError):
            pass
        raise NotifyError(redact(f"HTTP {exc.code} {description[:200]}".strip(), token)) from None
    except Exception as exc:  # noqa: BLE001 - any other failure: its text may carry the URL
        raise NotifyError(f"transport error ({type(exc).__name__})") from None
    if status != 200:
        raise NotifyError(f"HTTP {status}")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise NotifyError("reply is not JSON") from None
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        description = payload.get("description", "") if isinstance(payload, dict) else ""
        raise NotifyError(redact(f"not ok: {str(description)[:200]}", token))
    result = payload.get("result")
    message_id = result.get("message_id") if isinstance(result, dict) else None
    if not isinstance(message_id, int) or isinstance(message_id, bool):
        raise NotifyError("ok without a message_id")
    return message_id


def telegram_notifier(cfg: Config, opener: Opener = urllib.request.urlopen) -> Notifier:
    """Bot API sendMessage (E-08); delivered only on 200, ok:true and a message_id."""

    def notify(level: str, message: str, detail: str) -> bool:
        prefix = {"critical": "CRITICAL", "success": "OK"}.get(level, level.upper())
        try:
            token, chat_id = read_notify_config(cfg.notify_config, cfg.telegram_bot_id)
            message_id = send_telegram(token, chat_id, f"{prefix}: {message}\n\n{detail}",
                                       cfg.timeout_s, opener=opener)
        except NotifyError as exc:
            log("notify_failed", error=str(exc))
            return False
        except Exception as exc:  # noqa: BLE001 - never let a send crash the run or leak text
            log("notify_failed", error=f"unexpected {type(exc).__name__}")
            return False
        log("notify_sent", message_id=message_id)
        return True

    return notify


def log(event: str, **fields: Any) -> None:
    sys.stdout.write(json.dumps({"service": "reflex-deadman", "event": event, **fields},
                                default=str) + "\n")
    sys.stdout.flush()


def run(cfg: Config, probe: Probe, notify: Notifier, now: float) -> dict[str, Any]:
    state_path = cfg.state_dir / "state.json"
    state = load_state(state_path)
    results = run_checks(cfg, probe, now)
    alerts, resolved = [], []
    for r in results:
        entry, action = decide(state["checks"].get(r.check_id, {}), r.ok, now, cfg)
        state["checks"][r.check_id] = entry
        if action == "alert":
            alerts.append(r)
        elif action == "resolved":
            resolved.append(r)
    if alerts:
        headline = "Reflex dead-man: Reflex host " + ("unreachable" if alerts[0].check_id ==
                                                  "reflex-mesh-ssh" else "watchdog problem")
        lines = []
        for r in alerts:
            lines.append(f"[{r.check_id}] {r.problem}")
        lines.append("")
        lines.append("Fix:")
        n = 0
        for r in alerts:
            for step in r.fix:
                n += 1
                lines.append(f"{n}. {step}")
        delivered = notify("critical", headline, "\n".join(lines))
        for r in alerts:
            entry = state["checks"][r.check_id]
            entry["alerted"] = True
            entry["undelivered"] = not delivered
            if delivered:
                entry["last_alert_at"] = now
        log("alert", checks=[r.check_id for r in alerts], delivered=delivered)
    if resolved:
        delivered = notify("success", "Reflex dead-man: Reflex host RECOVERED",
                           "Recovered: " + ", ".join(r.check_id for r in resolved))
        log("resolved", checks=[r.check_id for r in resolved], delivered=delivered)
    # A check skipped this run (an earlier one failed) keeps its entry unchanged.
    state["last_run_at"] = now
    save_state(state_path, state)
    summary = {"failing": [r.check_id for r in results if not r.ok],
               "alerts": len(alerts), "resolved": len(resolved)}
    log("run_done", **summary)
    return summary


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    config_path = Path(args[0]) if args else CONFIG
    try:
        cfg = build_config(parse_env(config_path.read_text(encoding="utf-8")))
    except (OSError, DeadmanConfigError) as exc:
        log("config_error", error=str(exc) if isinstance(exc, DeadmanConfigError)
            else type(exc).__name__)
        return 78
    cfg.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    run(cfg, Probe(cfg), telegram_notifier(cfg), time.time())
    return 0


if __name__ == "__main__":
    sys.exit(main())
