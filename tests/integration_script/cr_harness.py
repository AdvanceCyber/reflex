"""Harness for the custom-reflex L suite (spec 9.1-9.4, 13.2; AT-055 L).

* :func:`python310` finds a CPython 3.10 interpreter, the manager's version (check P-02).
* :func:`build_script` copies ``wazuh/integrations/custom-reflex.py`` into a test
  directory and rewrites only its path, address and (optionally) cap constants, each
  exactly once, so the code under test is the shipped code.
* :class:`MockReflex` is a loopback HTTP endpoint that verifies every request with
  Reflex's own verifier (``reflex.crypto.intake_mac``) and answers from a script of
  actions: a status, an accept-and-stall, a slow trickle, or a reset mid-request.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import socket
import socketserver
import struct
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from reflex.crypto import intake_mac, keyring

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "wazuh" / "integrations" / "custom-reflex.py"
WRAPPER = ROOT / "wazuh" / "integrations" / "custom-reflex"
LOG_LINE_RE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} custom-reflex: (?P<msg>.*)$")
# Official image pinned by its multi-arch index digest, resolved on 2026-12-13 with
# `docker buildx imagetools inspect python:3.10-slim`.
PY310_IMAGE = (
    "python:3.10-slim@sha256:6ff506466f8b1e981719b468cc0023b8ef000b983cdec0eafe119d01f379e31d"
)


def python310() -> str:
    """Path of a CPython 3.10 interpreter: python3.10 on PATH, else the one uv manages."""
    candidates = [shutil.which("python3.10")]
    uv = shutil.which("uv")
    if uv:
        found = subprocess.run([uv, "python", "find", "--no-project", "3.10"],
                               capture_output=True, text=True, check=False)
        if found.returncode == 0:
            candidates.append(found.stdout.strip())
    for cand in candidates:
        if not cand:
            continue
        probe = subprocess.run([cand, "-I", "-c", "import sys; print(sys.version_info[:2])"],
                               capture_output=True, text=True, check=False)
        if probe.returncode == 0 and probe.stdout.strip() == "(3, 10)":
            return cand
    raise RuntimeError(
        "no Python 3.10 interpreter (the Wazuh manager's version, check P-02): put python3.10 "
        "on PATH, or run `uv python install 3.10`")


def build_script(dest: Path, overrides: dict[str, object]) -> Path:
    """Copy custom-reflex.py to ``dest`` with the named constants replaced (each exactly once)."""
    text = SCRIPT.read_text(encoding="utf-8")
    for name, value in overrides.items():
        pattern = re.compile(rf"^{name} = .*$", re.MULTILINE)
        text, count = pattern.subn(f"{name} = {value!r}", text)
        if count != 1:
            raise AssertionError(f"constant {name} found {count} times in custom-reflex.py")
    out = dest / "custom-reflex.py"
    out.write_text(text, encoding="utf-8")
    return out


@dataclass
class Received:
    """One request as the mock saw it."""

    method: str
    path: str
    headers: dict[str, str]
    body: bytes
    verdict: str | None  # None = authentic (intake_mac.verify), else the failure reason
    at: float


@dataclass
class MockReflex:
    """Loopback intake endpoint with scripted answers (actions consumed in order)."""

    key: str
    kid: str = "k1"
    default: tuple = ("status", 202)
    actions: list[tuple] = field(default_factory=list)
    received: list[Received] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.ring = keyring.parse(f"v1;active={self.kid};{self.kid}={self.key}")
        self._lock = threading.Lock()
        self.first_request = threading.Event()
        mock = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                mock._handle(self.request)

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._server = Server(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def _next_action(self) -> tuple:
        with self._lock:
            return self.actions.pop(0) if self.actions else self.default

    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(10)
        action = self._next_action()
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(65536)
            if not chunk:
                return
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        method, path, _ = lines[0].split(" ", 2)
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        if action[0] == "reset":
            # Reset mid-request (QA K-13): abortive close before the body is read.
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            conn.close()
            self._record(method, path, headers, body)
            return
        length = int(headers.get("content-length", "0"))
        while len(body) < length:
            chunk = conn.recv(65536)
            if not chunk:
                break
            body += chunk
        self._record(method, path, headers, body)
        kind = action[0]
        if kind == "stall":  # accept, read, never answer for action[1] seconds
            time.sleep(action[1])
            return
        if kind == "slow":  # answer action[1] after action[2] seconds
            time.sleep(action[2])
            self._respond(conn, action[1])
            return
        if kind == "trickle":  # one byte of the status line per action[1] seconds, forever
            try:
                for byte in b"HTTP/1.1 202 Accepted\r\n":
                    conn.sendall(bytes([byte]))
                    time.sleep(action[1])
            except OSError:
                return
            return
        self._respond(conn, action[1])

    @staticmethod
    def _respond(conn: socket.socket, status: int) -> None:
        body = json.dumps({"status": status}).encode()
        try:
            conn.sendall(
                f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
        except OSError:
            pass

    def _record(self, method: str, path: str, headers: dict[str, str], body: bytes) -> None:
        verdict = intake_mac.verify(
            self.ring,
            headers.get("x-reflex-key-id", ""),
            headers.get("x-reflex-timestamp", ""),
            headers.get("x-reflex-signature", ""),
            body,
            time.time(),
        )
        with self._lock:
            self.received.append(Received(method, path, headers, body, verdict, time.monotonic()))
        self.first_request.set()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@dataclass
class Run:
    returncode: int
    wall: float
    stdout: str
    stderr: str


@dataclass
class Env:
    """One test's integration directory layout and patched script."""

    root: Path
    script: Path
    key_file: Path
    queue: Path
    log_file: Path
    python: str
    key: str
    kid: str = "k1"

    @property
    def spool(self) -> Path:
        return self.queue / "spool.jsonl"

    @property
    def dead_letter(self) -> Path:
        return self.queue / "dead-letter.jsonl"

    def write_key(self, kid: str | None = None, key: str | None = None) -> None:
        text = f"kid={kid or self.kid}\nkey={key or self.key}\n"
        self.key_file.write_text(text, encoding="ascii")

    def write_alert(self, alert: dict | bytes, name: str = "alert.json") -> Path:
        path = self.root / name
        data = alert if isinstance(alert, bytes) else json.dumps(alert, indent=2).encode()
        path.write_bytes(data)
        return path

    def run(self, *args: str | Path, timeout: float = 30) -> Run:
        start = time.monotonic()
        proc = subprocess.run([self.python, "-I", str(self.script), *map(str, args)],
                              capture_output=True, text=True, timeout=timeout, check=False)
        return Run(proc.returncode, time.monotonic() - start, proc.stdout, proc.stderr)

    def start(self, *args: str | Path) -> subprocess.Popen:
        return subprocess.Popen([self.python, "-I", str(self.script), *map(str, args)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def log_messages(self) -> list[str]:
        if not self.log_file.exists():
            return []
        out = []
        for line in self.log_file.read_text(encoding="utf-8").splitlines():
            m = LOG_LINE_RE.match(line)
            assert m, f"malformed integrations.log line: {line!r}"
            out.append(m.group("msg"))
        return out

    def spool_lines(self) -> list[bytes]:
        return [x for x in self.spool.read_bytes().split(b"\n") if x] if self.spool.exists() else []

    def dead_lines(self) -> list[bytes]:
        if not self.dead_letter.exists():
            return []
        return [x for x in self.dead_letter.read_bytes().split(b"\n") if x]

    def prefill_spool(self, lines: list[bytes]) -> None:
        self.queue.mkdir(parents=True, exist_ok=True)
        self.spool.write_bytes(b"".join(x + b"\n" for x in lines))

    @contextmanager
    def hold(self, name: str) -> Iterator[None]:
        """Hold ``fcntl.flock`` on a queue lock file from the test process."""
        self.queue.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.queue / name, os.O_RDWR | os.O_CREAT, 0o640)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


def compact(alert: dict) -> bytes:
    """The body custom-reflex sends and spools (spec 9.2 step 1)."""
    return json.dumps(alert, separators=(",", ":"), ensure_ascii=False).encode()
