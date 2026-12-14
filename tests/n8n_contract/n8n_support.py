"""Support for the n8n contract suite (spec 13.2, AT-069; QA plan 3.3).

A local ``n8nio/n8n:2.20.9`` container started by digest from
``deploy/reflex-host/image-lock.json`` (testcontainers; port published on 127.0.0.1
only), an owner account and an API key made through n8n's REST API (the P-05
path), a mock Reflex machine API (claim and callback, verifying every engine
token with Reflex's own profile, :mod:`reflex.crypto.jwt_profile`) and the
HTTPS Wazuh API mock (``tests/mocks/wazuh_api.py``). The n8n container reaches
the mocks on the Docker host through ``host-gateway`` aliases: ``wazuh.manager``
(the P-10 manager name, so TLS host-name verification runs against the real
name) and ``reflex.mock``.

Every secret is generated per session, kept in memory or in 0700 temporary
directories, and never printed.
"""

from __future__ import annotations

import base64
import json
import os
import platform
import secrets
import socket
import string
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import jwt

ROOT = Path(__file__).resolve().parents[2]
IMAGE_LOCK = ROOT / "deploy" / "reflex-host" / "image-lock.json"
PROVISION = ROOT / "scripts" / "wazuh-host" / "provision_n8n_reflex.py"
TEMPLATE_DIR = Path(os.environ.get("REFLEX_N8N_TEMPLATE_DIR", ROOT / "n8n" / "workflows"))
OWNER_EMAIL = "owner@reflex-contract.invalid"
PROVISION_SCOPES = ("credential:create", "credential:delete", "credential:list",
                    "workflow:create", "workflow:read", "workflow:update", "workflow:list",
                    "workflow:activate")


def n8n_image() -> str:
    lock = json.loads(IMAGE_LOCK.read_text(encoding="utf-8"))
    entry = lock["digests"]["n8n"]
    digest = entry["digest"]
    if entry["ref"] != "n8nio/n8n:2.20.9" or not digest.startswith("sha256:") \
            or len(digest) != 71:
        raise RuntimeError("deploy/reflex-host/image-lock.json: malformed n8n entry")
    return f"n8nio/n8n:2.20.9@{digest}"


def mock_bind_host() -> str:
    """Where the host-side mocks listen so the n8n container reaches them via host-gateway.

    Docker Desktop (macOS) forwards host-gateway to the host's loopback, so the mocks
    stay on 127.0.0.1. On Linux host-gateway is the default bridge gateway, so the
    mocks bind that address (not every interface).
    """
    override = os.environ.get("REFLEX_N8N_MOCK_BIND")
    if override:
        return override
    if platform.system() == "Darwin":
        return "127.0.0.1"
    out = subprocess.run(["docker", "network", "inspect", "bridge", "--format",
                          "{{(index .IPAM.Config 0).Gateway}}"],
                         capture_output=True, text=True, check=True).stdout.strip()
    socket.inet_aton(out)
    return out


def random_password() -> str:
    alphabet = string.ascii_letters + string.digits
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(24))
        if any(c.isupper() for c in pw) and any(c.islower() for c in pw) \
                and any(c.isdigit() for c in pw):
            return pw


def wazuh_password() -> str:
    """A password meeting the Wazuh API policy (upper, lower, digit, symbol; 7.7)."""
    return random_password()[:20] + "#" + secrets.choice(string.digits) + "aZ"


# ------------------------------------------------------------------------ n8n API
class N8nApi:
    """REST client for the local throwaway n8n (owner cookie and public API key)."""

    def __init__(self, base: str) -> None:
        self.base = base.rstrip("/")
        self.cookies: dict[str, str] = {}
        self.api_key: str | None = None

    def call(self, method: str, path: str, body: Any = None, *, key: bool = False,
             headers: dict[str, str] | None = None, raw: bytes | None = None,
             timeout: float = 30) -> tuple[int, Any, dict[str, str]]:
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if key and self.api_key:
            req.add_header("X-N8N-API-KEY", self.api_key)
        if self.cookies:
            req.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in self.cookies.items()))
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status, payload, hdrs = resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            status, payload, hdrs = exc.code, exc.read(), dict(exc.headers)
        for k, v in hdrs.items():
            if k.lower() == "set-cookie":
                name, _, rest = v.partition("=")
                self.cookies[name] = rest.split(";", 1)[0]
        text = payload.decode("utf-8", "replace")
        try:
            return status, (json.loads(text) if text else None), hdrs
        except ValueError:
            return status, text, hdrs

    def setup_owner_and_key(self, scopes: tuple[str, ...] | None = None) -> None:
        st, _, _ = self.call("POST", "/rest/owner/setup", {
            "email": OWNER_EMAIL, "firstName": "Reflex", "lastName": "Contract",
            "password": random_password()})
        if st != 200:
            raise RuntimeError(f"n8n owner setup failed ({st})")
        st, body, _ = self.call("GET", "/rest/api-keys/scopes")
        offered = body.get("data", []) if isinstance(body, dict) else []
        wanted = list(scopes) if scopes else offered
        missing = [s for s in wanted if s not in offered]
        if st != 200 or missing:
            raise RuntimeError(f"n8n API key scopes unavailable: {missing}")
        self.api_key = self.make_key("reflex-contract-all", offered)

    def make_key(self, label: str, scopes: list[str]) -> str:
        st, body, _ = self.call("POST", "/rest/api-keys",
                                {"label": label, "scopes": scopes, "expiresAt": None})
        raw = body.get("data", {}).get("rawApiKey") if isinstance(body, dict) else None
        if st != 200 or not raw:
            raise RuntimeError(f"n8n API key creation failed ({st})")
        return raw

    def workflow_by_name(self, name: str) -> dict[str, Any] | None:
        st, body, _ = self.call("GET", "/api/v1/workflows?limit=250", key=True)
        assert st == 200, st
        for w in body["data"]:
            if w["name"] == name:
                return w
        return None

    def webhook(self, path: str, authorization: str | None, body: Any = None,
                timeout: float = 60) -> tuple[int, Any, dict[str, str]]:
        headers = {} if authorization is None else {"Authorization": authorization}
        raw = json.dumps({} if body is None else body).encode()
        return self.call("POST", f"/webhook/{path}", raw=raw, headers=headers, timeout=timeout)


# ------------------------------------------------------------------- Reflex mock
@dataclass
class EngineCall:
    path: str
    at: float
    status: int
    claims: dict[str, Any] | None
    error: str | None
    headers: dict[str, str] = field(default_factory=dict)


class ReflexMock:
    """Mock machine API: ``/api/engine/claim`` and ``/api/engine/callback``.

    Each presented token is verified with :func:`reflex.crypto.jwt_profile.verify_engine_token`
    against the engine ring and parsed with Reflex's own claim or callback parser, so a
    token n8n signs here is one the real endpoint would accept. ``claim_mode`` and
    ``callback_script`` choose the answers (see :meth:`_behaviour`).
    """

    def __init__(self, engine_ring: str, host: str) -> None:
        from reflex.crypto.keyring import parse

        self.ring = parse(engine_ring, name="engine ring")
        self.host = host
        self.port = 0
        self.calls: list[EngineCall] = []
        self.claim_mode: Any = 200
        self.callback_script: list[Any] = [200]
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None

    def reset(self) -> None:
        with self._lock:
            self.calls.clear()
        self.claim_mode = 200
        self.callback_script = [200]

    def of(self, kind: str) -> list[EngineCall]:
        with self._lock:
            return [c for c in self.calls if c.path == f"/api/engine/{kind}"]

    def wait_for(self, kind: str, count: int, timeout: float) -> list[EngineCall]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            got = self.of(kind)
            if len(got) >= count:
                return got
            time.sleep(0.1)
        return self.of(kind)

    def _verify(self, path: str, authorization: str | None) -> tuple[dict | None, str | None]:
        from reflex.crypto import jwt_profile
        from reflex.services import callback as cb_service
        from reflex.services import claim as claim_service

        audience = jwt_profile.AUD_CLAIM if path.endswith("/claim") else jwt_profile.AUD_CALLBACK
        try:
            verified = jwt_profile.verify_engine_token(authorization, audience, self.ring)
            if audience == jwt_profile.AUD_CLAIM:
                claim_service.parse_claims(verified.claims)
            else:
                cb_service.parse_claims(verified.claims)
        except Exception as exc:  # noqa: BLE001 - recorded for the assertion
            return None, f"{exc.__class__.__name__}:{getattr(exc, 'reason', exc)}"
        return dict(verified.claims), None

    def _behaviour(self, path: str, attempt: int) -> Any:
        if path.endswith("/claim"):
            return self.claim_mode
        script = self.callback_script or [200]
        return script[min(attempt, len(script) - 1)]

    def start(self) -> ReflexMock:
        mock = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: Any) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                path = urllib.parse.urlsplit(self.path).path
                if path not in ("/api/engine/claim", "/api/engine/callback"):
                    self._send(404, {"error": "not_found"})
                    return
                claims, error = mock._verify(path, self.headers.get("Authorization"))
                with mock._lock:
                    attempt = len([c for c in mock.calls if c.path == path])
                behaviour = mock._behaviour(path, attempt)
                status = behaviour if isinstance(behaviour, int) else 0
                call = EngineCall(path, time.monotonic(), status, claims, error,
                                  {k: v for k, v in self.headers.items()
                                   if k.lower() != "authorization"})
                with mock._lock:
                    mock.calls.append(call)
                if isinstance(behaviour, tuple) and behaviour[0] in ("delay", "hang"):
                    time.sleep(behaviour[1])
                    status = behaviour[2] if len(behaviour) > 2 else 200
                    call.status = status
                if behaviour == "302":
                    call.status = 302
                    self.send_response(302)
                    self.send_header("Location", "http://reflex.mock:1/elsewhere")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if error is not None and status == 200:
                    call.status = 403
                    self._send(403, {"error": "invalid_token"})
                    return
                body = {"status": "claimed"} if path.endswith("/claim") else {"status": "ok"}
                if status != 200:
                    body = {"error": "refused"}
                try:
                    self._send(status, body)
                except (BrokenPipeError, ConnectionResetError):
                    return

            def _send(self, status: int, body: dict) -> None:
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        server = ThreadingHTTPServer((self.host, 0), Handler)
        server.daemon_threads = True
        self._server = server
        self.port = server.server_address[1]
        threading.Thread(target=server.serve_forever, name="reflex-mock", daemon=True).start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


# ------------------------------------------------------------------ dispatch JWTs
def new_key() -> str:
    """A 5.3.1 key: 64 base64url characters (the key bytes are the ASCII string, A-10)."""
    return base64.urlsafe_b64encode(secrets.token_bytes(48)).decode().rstrip("=")


@dataclass
class DispatchFactory:
    """Real Reflex dispatch tokens (5.5.1 claim set, :mod:`reflex.services.dispatch`)."""

    key: str
    agent_id: str

    def claims(self, purpose: str = "act", **override: Any) -> dict[str, Any]:
        from reflex.services import dispatch

        now = int(time.time())
        claims = dispatch.build_claims(
            purpose=purpose, jti=dispatch.new_jti(), iat=now, run_id=uuid.uuid4(),
            incident_id=uuid.uuid4(), tenant_id=uuid.uuid4(), tenant_slug="zero",
            agent_id=self.agent_id, srcip="203.0.113.77", block_until=now + 3600,
            approver={"id": uuid.uuid4(), "telegram_user_id": 4242, "channel": "telegram",
                      "decided_at": "2026-12-13T12:00:00Z"},
            rb_token=secrets.token_hex(32))
        claims.update(override)
        return claims

    def token(self, claims: dict[str, Any], key: str | None = None,
              algorithm: str = "HS256") -> str:
        from reflex.services import dispatch

        k = (key or self.key).encode("ascii")
        if key is None and algorithm == "HS256" and set(claims) == dispatch.CLAIM_KEYS:
            try:
                return dispatch.encode_token(claims, k)
            except dispatch.DispatchError:
                pass  # tampered values: sign the raw set below
        return jwt.encode(claims, k, algorithm=algorithm)


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def alg_none_token(claims: dict[str, Any]) -> str:
    head = b64u(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64u(json.dumps(claims, separators=(",", ":")).encode())
    return f"{head}.{body}."


def decode_unverified(token: str) -> tuple[dict, dict]:
    return (jwt.get_unverified_header(token),
            jwt.decode(token, options={"verify_signature": False}))


# ----------------------------------------------------------------- provisioning
@dataclass
class Provisioned:
    act_id: str
    rollback_id: str
    exports: Path
    stdout: str


def write_secret(directory: Path, name: str, value: str) -> None:
    fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(value + "\n")


def container_baseline(container: str, path: Path) -> None:
    import hashlib

    env = subprocess.run(["docker", "inspect", "--format", "{{json .Config.Env}}", container],
                         capture_output=True, check=True).stdout
    started = subprocess.run(["docker", "inspect", "--format", "{{.State.StartedAt}}",
                              container], capture_output=True, check=True, text=True).stdout
    path.write_text(f"container: {container}\nenv_sha256: {hashlib.sha256(env).hexdigest()}\n"
                    f"started_at: {started.strip()}\nRESULT baseline written\n",
                    encoding="utf-8")


def run_provision(*, n8n_url: str, container: str, api_key: str, secrets_: dict[str, str],
                  config: dict[str, Any], workdir: Path, mode: str = "all",
                  templates: Path | None = None, date: str = "20261213",
                  extra: Callable[[Path], None] | None = None) -> subprocess.CompletedProcess:
    """Run the real provision_n8n_reflex.py the way the 7.6 wrapper does."""
    work = workdir / "work"
    work.mkdir(mode=0o700)
    for name, value in secrets_.items():
        write_secret(work, name, value)
    write_secret(work, "api_key", api_key)
    cfg = workdir / "config.json"
    cfg.write_text(json.dumps(config), encoding="utf-8")
    baseline = workdir / "AT-064-baseline.txt"
    container_baseline(container, baseline)
    if extra:
        extra(workdir)
    cmd = [sys.executable, "-I", str(PROVISION), "--work", str(work), "--mode", mode,
           "--templates", str(templates or TEMPLATE_DIR), "--config", str(cfg),
           "--out", str(workdir / "exports"), "--baseline", str(baseline),
           "--n8n-url", n8n_url, "--container", container, "--date", date]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)
