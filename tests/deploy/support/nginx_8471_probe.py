"""Probe for deploy/wazuh-host/nginx/reflex-8471.conf, run inside the nginx container's network.

A stub on 127.0.0.1:5678 stands in for n8n and records what reaches it. Raw HTTP/1.1
requests (the request target is sent byte for byte, so nothing normalises it first) go
to 127.0.0.1:8471. Prints one JSON object: {"cases": [...], "upstream": [...]}.

Usage: python3 -I nginx_8471_probe.py
"""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM: list[dict] = []


class Stub(BaseHTTPRequestHandler):
    def _any(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        UPSTREAM.append({"method": self.command, "target": self.path,
                         "headers": {k.lower(): v for k, v in self.headers.items()},
                         "body_len": len(body)})
        status = int(self.headers.get("X-Stub-Status") or 200)
        out = b'{"stub":true}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    do_GET = do_POST = do_PUT = do_DELETE = _any

    def log_message(self, *args) -> None:  # keep stdout for the JSON result
        pass


def raw(method: str, target: str, headers: dict[str, str] | None = None,
        body: bytes = b"") -> int:
    lines = [f"{method} {target} HTTP/1.1", "Host: wazuh-host.mesh", "Connection: close",
             f"Content-Length: {len(body)}"]
    lines += [f"{k}: {v}" for k, v in (headers or {}).items()]
    data = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body
    with socket.create_connection(("127.0.0.1", 8471), timeout=10) as s:
        s.sendall(data)
        buf = b""
        while b"\r\n" not in buf:
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    return int(buf.split(b" ", 2)[1])


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 5678), Stub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", 8471), timeout=1).close()
            break
        except OSError:
            time.sleep(0.1)
    spoof = {"Authorization": "Bearer probe.header.value", "X-Forwarded-For": "1.2.3.4",
             "X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "https",
             "X-Real-IP": "1.2.3.4", "Forwarded": "for=1.2.3.4"}
    cases = []

    def case(name, method, target, headers=None, body=b"{}"):
        before = len(UPSTREAM)
        status = raw(method, target, headers, body)
        time.sleep(0.05)
        cases.append({"name": name, "method": method, "target": target, "status": status,
                      "upstream_hits": len(UPSTREAM) - before})

    case("act", "POST", "/webhook/reflex-p1-act", spoof)
    case("rollback", "POST", "/webhook/reflex-p1-rollback", spoof)
    case("upstream-409", "POST", "/webhook/reflex-p1-act", {"X-Stub-Status": "409"})
    case("upstream-503", "POST", "/webhook/reflex-p1-rollback", {"X-Stub-Status": "503"})
    for target in ("/webhook/reflex-p1-act", "/webhook/reflex-p1-rollback"):
        for method in ("GET", "PUT", "DELETE", "HEAD"):
            case("method", method, target, body=b"")
    for target in ("/", "/rest/login", "/home/workflows", "/webhook/wazuh-soar",
                   "/webhook-test/reflex-p1-act", "/webhook/reflex-p1-act/",
                   "/webhook/reflex-p1-act?x=1", "/webhook/reflex-p1-act?",
                   "//webhook/reflex-p1-act", "/webhook//reflex-p1-act",
                   "/webhook/./reflex-p1-act", "/webhook/x/../reflex-p1-act",
                   "/webhook/reflex-p1-act%2F..%2Freflex-p1-rollback",
                   "/webhook%2Freflex-p1-act", "/webhook%5Creflex-p1-act",
                   "/webhook/reflex%2Dp1%2Dact", "/webhook/REFLEX-P1-ACT",
                   "/webhook/reflex-p1-act#x"):
        case("path", "POST", target)
    case("body-16k", "POST", "/webhook/reflex-p1-act", body=b"x" * 16384)
    case("body-over-16k", "POST", "/webhook/reflex-p1-act", body=b"x" * 16385)
    server.shutdown()
    print(json.dumps({"cases": cases, "upstream": UPSTREAM}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
