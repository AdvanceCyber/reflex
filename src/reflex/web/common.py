"""Shared web pieces for both API services (spec 5.1, 5.2, 5.9.1, 12.1).

[REQ-SEC-003, REQ-CISO-018, REQ-CISO-019]

- :func:`create_api`: FastAPI with ``docs_url``, ``redoc_url`` and
  ``openapi_url`` off and ``debug=False``, the request-ID middleware and the
  500 handler (5.2).
- :class:`RequestIdMiddleware`: 16 random bytes as hex, bound to the log
  context and returned as ``X-Request-Id`` (5.9.1 step 1, 12.1).
- :func:`error_response` and the fixed bodies of the 5.1 status-code rule;
  validation errors never echo values (REQ-CISO-019).
- :func:`read_body_capped`: reads at most ``limit + 1`` bytes (5.4.2 step 2).
- :func:`peer`: the socket peer only; forwarding headers are never read
  (uvicorn runs with ``--no-proxy-headers``) `[REQ-CISO-018]`.
- :func:`auth_summary_loop`: logs ``auth_failure_summary`` every 60 s when
  non-zero (5.1).
- :data:`health_router` with :class:`HealthState`: ``GET /livez`` and
  ``GET /healthz`` for both API services (5.8.2), backed by
  :mod:`reflex.services.status`.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any, Final

from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import JSONResponse
from psycopg_pool import AsyncConnectionPool
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from reflex import logs
from reflex.logs import AuthFailureSampler
from reflex.services import status

log = logging.getLogger("reflex.web")

REQUEST_ID_HEADER: Final = "x-request-id"
SUMMARY_POLL_S: Final = 5.0

UNAUTHORIZED: Final = {"error": "unauthorized"}
FORBIDDEN: Final = {"error": "forbidden"}
PAYLOAD_TOO_LARGE: Final = {"error": "payload_too_large"}


def new_request_id() -> str:
    """16 random bytes, lowercase hex (5.9.1 step 1)."""
    return secrets.token_hex(16)


class RequestIdMiddleware:
    """Pure ASGI middleware: request ID in ``scope['state']``, log context and header."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = new_request_id()
        scope.setdefault("state", {})["request_id"] = request_id

        async def send_with_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers.append((REQUEST_ID_HEADER.encode("latin-1"), request_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        with logs.bind(request_id=request_id):
            await self.app(scope, receive, send_with_id)


def request_id_of(request: Request) -> str:
    """The request ID set by :class:`RequestIdMiddleware` (a fresh one if absent)."""
    state = request.scope.get("state") or {}
    value = state.get("request_id")
    return value if isinstance(value, str) else new_request_id()


def error_response(
    status: int, body: dict[str, Any], headers: dict[str, str] | None = None
) -> JSONResponse:
    """A JSON error with one of the fixed 5.1 bodies."""
    return JSONResponse(status_code=status, content=body, headers=headers)


def invalid_request(fields: Iterable[str]) -> JSONResponse:
    """422 ``{"error":"invalid_request","fields":[<names>]}``; never values (REQ-CISO-019)."""
    return error_response(422, {"error": "invalid_request", "fields": list(fields)})


def internal_error(request: Request) -> JSONResponse:
    """500 ``{"error":"internal","request_id":"<id>"}``."""
    return error_response(500, {"error": "internal", "request_id": request_id_of(request)})


async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
    logs.log_event(log, "internal_error", logging.ERROR, path=request.url.path,
                   error=type(exc).__name__, sqlstate=getattr(exc, "sqlstate", None) or "")
    return internal_error(request)


def create_api(title: str, lifespan: Any = None) -> FastAPI:
    """A FastAPI app with no docs, no OpenAPI, no debug, request IDs and the 500 rule."""
    app = FastAPI(title=title, docs_url=None, redoc_url=None, openapi_url=None, debug=False,
                  lifespan=lifespan)
    app.add_middleware(RequestIdMiddleware)
    app.add_exception_handler(Exception, _unhandled)
    return app


def peer(request: Request) -> str:
    """The socket peer address (``request.client.host``), never a forwarding header."""
    client = request.client
    return client.host if client is not None else "unknown"


def content_length(request: Request) -> int | None:
    """The ``Content-Length`` header as an integer, ``None`` if absent or not a number."""
    raw = request.headers.get("content-length")
    if raw is None or not raw.isascii() or not raw.isdigit():
        return None
    return int(raw)


async def read_body_capped(request: Request, limit: int) -> bytes | None:
    """Read the body, stopping after ``limit + 1`` bytes; ``None`` when it exceeds ``limit``."""
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        room = limit + 1 - total
        chunks.append(chunk[:room])
        total += min(len(chunk), room)
        if total > limit:
            return None
    return b"".join(chunks)


async def auth_summary_loop(sampler: AuthFailureSampler, poll_s: float = SUMMARY_POLL_S) -> None:
    """Call :meth:`AuthFailureSampler.maybe_summarize` until cancelled (it self-limits to 60 s)."""
    while True:
        await asyncio.sleep(poll_s)
        sampler.maybe_summarize()


# --------------------------------------------------------------------------
# Health endpoints, mounted in both API services (5.2, 5.8.2) [REQ-OPS-002]
# --------------------------------------------------------------------------
LIVEZ_PATH: Final = "/livez"
HEALTHZ_PATH: Final = "/healthz"


@dataclass
class HealthState:
    """What the health routes read from ``app.state.health``.

    ``pool`` returns the service's asyncio pool (``None`` before the lifespan
    opened it); ``started`` is ``time.monotonic()`` at app creation, for the
    "never ticked and up more than 60 s" rule of 5.8.2.
    """

    pool: Callable[[], AsyncConnectionPool | None]
    test_mode: bool
    started: float = field(default_factory=time.monotonic)
    monotonic: Callable[[], float] = time.monotonic

    def uptime_s(self) -> float:
        return self.monotonic() - self.started


health_router = APIRouter()


@health_router.get(LIVEZ_PATH)
async def livez(request: Request) -> JSONResponse:
    """200 ``{"status":"live"}`` or 503 ``{"status":"down"}``; no other field."""
    state: HealthState = request.app.state.health
    if await status.livez_async(state.pool()):
        return JSONResponse(status_code=200, content={"status": status.LIVE})
    return JSONResponse(status_code=503, content={"status": status.DOWN})


@health_router.get(HEALTHZ_PATH)
async def healthz(request: Request) -> JSONResponse:
    """200 ``{"status":"ok"}`` or 503 ``{"status":"degraded"}``; no other field."""
    state: HealthState = request.app.state.health
    healthy = await status.healthz_async(state.pool(), test_mode=state.test_mode,
                                         uptime_s=state.uptime_s())
    if healthy:
        return JSONResponse(status_code=200, content={"status": status.HEALTH_OK})
    return JSONResponse(status_code=503, content={"status": status.HEALTH_DEGRADED})


# --------------------------------------------------------------------------
# Operator-port middleware pieces (5.9.1 steps 2 and 3) [REQ-CISO-002, REQ-CISO-020]
# --------------------------------------------------------------------------
class SecurityHeadersMiddleware:
    """Set fixed response headers on every response, replacing any earlier value.

    Applied outside the host check and the error-page handler, so 400, 404, 500
    and static responses carry the headers too (5.9.1 step 3).
    """

    def __init__(self, app: ASGIApp, headers: Iterable[tuple[str, str]]) -> None:
        self.app = app
        self.headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers]
        self._names = {k for k, _ in self.headers}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                kept = [(k, v) for k, v in message.get("headers", [])
                        if k.lower() not in self._names]
                message = {**message, "headers": kept + self.headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


class HostCheckMiddleware:
    """Pass only requests with exactly one ``Host`` header whose value is allowed.

    Anything else, including a missing header, is answered by ``reject`` (an
    ASGI app that renders the 400 page) without reaching the routes (5.9.1 step 2).
    """

    def __init__(self, app: ASGIApp, allowed: Iterable[str], reject: ASGIApp) -> None:
        self.app = app
        self.allowed = frozenset(h.encode("latin-1") for h in allowed)
        self.reject = reject

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        hosts = [v for k, v in scope.get("headers", []) if k.lower() == b"host"]
        if len(hosts) == 1 and hosts[0] in self.allowed:
            await self.app(scope, receive, send)
            return
        await self.reject(scope, receive, send)
