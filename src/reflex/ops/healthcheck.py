"""Compose healthcheck probes (spec 1.3, 5.8.2, 12.2) [REQ-OPS-001, REQ-OPS-002, REQ-CISO-020].

Run as ``python -I -m reflex.ops.healthcheck <mode> …`` from the Compose
``healthcheck`` of each long-running Reflex service. Standard library only,
so a probe never imports the application or opens a database connection of
its own:

``http --port P --host-header H``
    ``GET http://127.0.0.1:P/livez`` with ``Host: H`` (the operator port's
    Host check of 5.9.1 applies to ``/livez`` too, so its probe sends
    ``localhost:8472``); exit 0 on 200, else 1.

``heartbeat --file F --max-age S``
    exit 0 when ``F`` exists and its mtime is at most ``S`` seconds old
    (``reflex-worker`` 30 s, ``reflex-backup`` 120 s), else 1.

Exit 64 on a usage error. Nothing is printed on success; a failure prints
one short reason on stderr (Docker keeps it in the health log).
"""

from __future__ import annotations

import argparse
import http.client
import os
import re
import sys
import time
from collections.abc import Sequence
from typing import Final, NoReturn

LIVEZ_PATH: Final = "/livez"
HTTP_TIMEOUT_S: Final = 2.5  # below the Compose `timeout: 3s`
EX_OK: Final = 0
EX_UNHEALTHY: Final = 1
EX_USAGE: Final = 64
_HOST_HEADER_RE: Final = re.compile(r"[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?")


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        print(f"healthcheck: {message}", file=sys.stderr)
        sys.exit(EX_USAGE)


def _port(text: str) -> int:
    if not text.isascii() or not text.isdigit() or not 1 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError("port must be 1..65535")
    return int(text)


def _host_header(text: str) -> str:
    if not _HOST_HEADER_RE.fullmatch(text):
        raise argparse.ArgumentTypeError("host header must be host[:port]")
    return text


def _max_age(text: str) -> int:
    if not text.isascii() or not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError("max-age must be a positive number of seconds")
    return int(text)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="reflex.ops.healthcheck", description=__doc__.splitlines()[0])
    modes = parser.add_subparsers(dest="mode", required=True)
    http_mode = modes.add_parser("http", help="GET /livez on 127.0.0.1")
    http_mode.add_argument("--port", type=_port, required=True)
    http_mode.add_argument("--host-header", type=_host_header, required=True)
    beat = modes.add_parser("heartbeat", help="heartbeat file age")
    beat.add_argument("--file", required=True)
    beat.add_argument("--max-age", type=_max_age, required=True)
    return parser


def check_http(port: int, host_header: str, *, address: str = "127.0.0.1",
               timeout: float = HTTP_TIMEOUT_S) -> tuple[bool, str]:
    """``(healthy, reason)`` for ``GET /livez``; healthy only on HTTP 200."""
    conn = http.client.HTTPConnection(address, port, timeout=timeout)
    try:
        conn.putrequest("GET", LIVEZ_PATH, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host_header)
        conn.putheader("User-Agent", "reflex-healthcheck")
        conn.endheaders()
        response = conn.getresponse()
        response.read(1024)
        if response.status == 200:
            return True, "ok"
        return False, f"livez status {response.status}"
    except (OSError, http.client.HTTPException) as exc:
        return False, f"livez unreachable ({type(exc).__name__})"
    finally:
        conn.close()


def check_heartbeat(path: str, max_age_s: int, *, now: float | None = None) -> tuple[bool, str]:
    """``(healthy, reason)`` for the heartbeat file's mtime age."""
    try:
        mtime = os.stat(path).st_mtime
    except OSError as exc:
        return False, f"heartbeat missing ({type(exc).__name__})"
    age = (time.time() if now is None else now) - mtime
    if age <= max_age_s:
        return True, "ok"
    return False, f"heartbeat {int(age)} s old (limit {max_age_s} s)"


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.mode == "http":
        healthy, reason = check_http(args.port, args.host_header)
    else:
        healthy, reason = check_heartbeat(args.file, args.max_age)
    if not healthy:
        print(f"healthcheck: {reason}", file=sys.stderr)
        return EX_UNHEALTHY
    return EX_OK


if __name__ == "__main__":
    sys.exit(main())
