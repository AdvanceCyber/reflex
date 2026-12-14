"""Compose healthcheck probes (spec 1.3, 5.8.2) [REQ-OPS-001, REQ-OPS-002, REQ-CISO-020].

``http`` mode sends ``GET /livez`` with the given ``Host`` header to a local
test server and is healthy only on 200; ``heartbeat`` mode compares the
file's mtime with ``--max-age``; usage errors exit 64.
"""

from __future__ import annotations

import http.server
import os
import threading
import time

import pytest

from reflex.ops import healthcheck


class _Handler(http.server.BaseHTTPRequestHandler):
    status = 200
    seen: list = []

    def do_GET(self) -> None:  # noqa: N802 - http.server API
        type(self).seen.append((self.path, self.headers.get("Host")))
        self.send_response(type(self).status)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args) -> None:
        return


@pytest.fixture
def server():
    _Handler.seen = []
    srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


def test_http_ok_sends_host_header(server):
    _Handler.status = 200
    port = server.server_address[1]
    assert healthcheck.main(["http", "--port", str(port), "--host-header", "localhost:8472"]) == 0
    assert _Handler.seen == [("/livez", "localhost:8472")]


def test_http_503_is_unhealthy(server, capsys):
    _Handler.status = 503
    port = server.server_address[1]
    assert healthcheck.main(["http", "--port", str(port), "--host-header",
                             "127.0.0.1:8470"]) == 1
    assert "503" in capsys.readouterr().err


def test_http_unreachable_is_unhealthy():
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    assert healthcheck.main(["http", "--port", str(port), "--host-header", "x:1"]) == 1


def test_heartbeat(tmp_path):
    beat = tmp_path / "heartbeat"
    assert healthcheck.main(["heartbeat", "--file", str(beat), "--max-age", "30"]) == 1
    beat.touch()
    assert healthcheck.main(["heartbeat", "--file", str(beat), "--max-age", "30"]) == 0
    old = time.time() - 31
    os.utime(beat, (old, old))
    assert healthcheck.main(["heartbeat", "--file", str(beat), "--max-age", "30"]) == 1
    assert healthcheck.main(["heartbeat", "--file", str(beat), "--max-age", "120"]) == 0


@pytest.mark.parametrize("argv", [
    [], ["http"], ["http", "--port", "0", "--host-header", "a"],
    ["http", "--port", "80", "--host-header", "bad host"],
    ["heartbeat", "--file", "x", "--max-age", "0"], ["ping"],
])
def test_usage_exits_64(argv):
    with pytest.raises(SystemExit) as exc:
        healthcheck.main(argv)
    assert exc.value.code == 64
