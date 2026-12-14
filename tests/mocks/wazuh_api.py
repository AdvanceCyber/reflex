"""HTTPS mock of the Wazuh API for the n8n contract suite (spec 13.1 ``mocks/wazuh_api.py``).

[REQ-N8N-005, REQ-N8N-007, REQ-CISO-031; spec 7.3, 9.7; P-10]

:class:`TestCA` makes a throwaway certificate authority and a server
certificate naming ``wazuh.manager`` (the manager's alias on ``n8n_default``,
P-10) with the ``cryptography`` package; nothing is written outside the
directory the caller gives. :class:`WazuhApiMock` serves, over TLS with that
certificate, the three calls the Reflex workflows make (spec 9.7):

* ``POST /security/user/authenticate?raw=true`` with HTTP Basic auth: the raw
  JWT-shaped token as text (200), or 401;
* ``PUT /active-response?agents_list=<id>`` with ``Authorization: Bearer <token>``:
  the 4.14 response shape recorded by P-04.1;
* ``DELETE /security/user/authenticate`` (logout, P-06.1): 200.

Behaviour is scripted per test through :attr:`auth_mode` and :attr:`ar_mode`;
every request is recorded (method, path, query, the parsed JSON body, and
whether a Basic or Bearer credential was valid; never the credential itself).
"""

from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import json
import secrets
import socket
import ssl
import struct
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

MANAGER_NAME = "wazuh.manager"


@dataclass
class TestCA:
    """A CA plus one server certificate for ``names``; PEM files in ``directory``."""

    directory: Path
    names: tuple[str, ...] = (MANAGER_NAME, "localhost")
    ca_pem: str = field(init=False)
    cert_path: Path = field(init=False)
    key_path: Path = field(init=False)

    __test__ = False  # not a pytest test class

    def __post_init__(self) -> None:
        now = dt.datetime.now(dt.UTC)
        ca_key = ec.generate_private_key(ec.SECP384R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Reflex test Wazuh API CA")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name).issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                           critical=False)
            .sign(ca_key, hashes.SHA384())
        )
        key = ec.generate_private_key(ec.SECP384R1())
        sans: list[x509.GeneralName] = []
        for n in self.names:
            try:
                sans.append(x509.IPAddress(ipaddress.ip_address(n)))
            except ValueError:
                sans.append(x509.DNSName(n))
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self.names[0])]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                           critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA384())
        )
        self.directory.mkdir(parents=True, exist_ok=True)
        self.ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        self.cert_path = self.directory / "server.crt"
        self.key_path = self.directory / "server.key"
        self.cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        self.key_path.chmod(0o600)


@dataclass
class Recorded:
    method: str
    path: str
    query: dict[str, list[str]]
    body: Any
    basic_ok: bool
    bearer_ok: bool
    at: float


class WazuhApiMock:
    """Threaded HTTPS server; ``start()`` binds ``host`` on a free port."""

    def __init__(self, ca: TestCA, users: dict[str, str], host: str = "127.0.0.1") -> None:
        self.ca = ca
        self.users = dict(users)
        self.host = host
        self.port = 0
        self.records: list[Recorded] = []
        self.issued: set[str] = set()
        # auth_mode: "ok", "401", "302", ("delay", seconds)
        self.auth_mode: Any = "ok"
        # ar_mode: "ok", "zero" (total_affected_items 0), "failed" (one failed item),
        # ("delay", seconds) then ok, "reset" (close the connection after the request)
        self.ar_mode: Any = "ok"
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # -------------------------------------------------------------- control
    def reset(self) -> None:
        with self._lock:
            self.records.clear()
            self.issued.clear()
        self.auth_mode = "ok"
        self.ar_mode = "ok"

    def calls(self, method: str | None = None, path: str | None = None) -> list[Recorded]:
        with self._lock:
            return [r for r in self.records
                    if (method is None or r.method == method) and (path is None or r.path == path)]

    def start(self) -> WazuhApiMock:
        mock = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: Any) -> None:  # quiet
                return

            def _send(self, status: int, body: bytes, ctype: str = "application/json",
                      headers: dict[str, str] | None = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _record(self) -> Recorded:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw) if raw else None
                except ValueError:
                    body = raw.decode("utf-8", "replace")
                parsed = urllib.parse.urlsplit(self.path)
                auth = self.headers.get("Authorization") or ""
                basic_ok = False
                if auth.startswith("Basic "):
                    try:
                        user, _, pw = base64.b64decode(auth[6:]).decode().partition(":")
                        basic_ok = mock.users.get(user) == pw
                    except (ValueError, UnicodeDecodeError):
                        basic_ok = False
                bearer_ok = auth.startswith("Bearer ") and auth[7:] in mock.issued
                rec = Recorded(self.command, parsed.path, urllib.parse.parse_qs(parsed.query),
                               body, basic_ok, bearer_ok, time.monotonic())
                with mock._lock:
                    mock.records.append(rec)
                return rec

            def _reset_connection(self) -> None:
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                           struct.pack("ii", 1, 0))
                self.close_connection = True
                self.connection.close()

            def do_POST(self) -> None:  # noqa: N802
                rec = self._record()
                if rec.path != "/security/user/authenticate" or rec.query.get("raw") != ["true"]:
                    self._send(404, b'{"title":"Not Found"}')
                    return
                mode = mock.auth_mode
                if isinstance(mode, tuple) and mode[0] == "delay":
                    time.sleep(mode[1])
                if mode == "302":
                    self._send(302, b"", "text/plain", {"Location": "https://example.invalid/"})
                    return
                if mode == "401" or not rec.basic_ok:
                    self._send(401, b'{"title":"Unauthorized","detail":"Invalid credentials"}')
                    return
                token = ".".join(base64.urlsafe_b64encode(secrets.token_bytes(n)).rstrip(b"=")
                                 .decode() for n in (24, 96, 32))
                with mock._lock:
                    mock.issued.add(token)
                self._send(200, token.encode(), "text/plain; charset=utf-8")

            def do_PUT(self) -> None:  # noqa: N802
                rec = self._record()
                if rec.path != "/active-response":
                    self._send(404, b'{"title":"Not Found"}')
                    return
                if not rec.bearer_ok:
                    self._send(401, b'{"title":"Unauthorized","detail":"Invalid token"}')
                    return
                mode = mock.ar_mode
                if mode == "reset":
                    self._reset_connection()
                    return
                if isinstance(mode, tuple) and mode[0] == "delay":
                    time.sleep(mode[1])
                agents = (rec.query.get("agents_list") or [""])[0].split(",")
                if mode == "zero":
                    data = {"affected_items": [], "total_affected_items": 0,
                            "total_failed_items": 1,
                            "failed_items": [{"error": {"code": 1707, "message":
                                              "Cannot send request, agent is not active"},
                                              "id": agents}]}
                    payload = {"data": data, "message": "AR command was not sent to any agent",
                               "error": 1}
                elif mode == "failed":
                    data = {"affected_items": [], "total_affected_items": 0,
                            "total_failed_items": 1,
                            "failed_items": [{"error": {"code": 1701,
                                                        "message": "Agent does not exist"},
                                              "id": agents}]}
                    payload = {"data": data, "message": "AR command was not sent to any agent",
                               "error": 1}
                else:
                    data = {"affected_items": agents, "total_affected_items": len(agents),
                            "total_failed_items": 0, "failed_items": []}
                    payload = {"data": data, "message": "AR command was sent to all agents",
                               "error": 0}
                self._send(200, json.dumps(payload).encode())

            def do_DELETE(self) -> None:  # noqa: N802
                rec = self._record()
                if rec.path != "/security/user/authenticate":
                    self._send(404, b'{"title":"Not Found"}')
                    return
                if not rec.bearer_ok:
                    self._send(401, b'{"title":"Unauthorized"}')
                    return
                self._send(200, b'{"data":{"msg":"User wazuh was successfully logged out"},'
                                b'"error":0}')

            def do_GET(self) -> None:  # noqa: N802
                self._record()
                self._send(401, b'{"title":"Unauthorized"}')

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(self.ca.cert_path), str(self.ca.key_path))
        server = ThreadingHTTPServer((self.host, 0), Handler)
        server.daemon_threads = True
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        self._server = server
        self.port = server.server_address[1]
        self._thread = threading.Thread(target=server.serve_forever, name="wazuh-api-mock",
                                        daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
