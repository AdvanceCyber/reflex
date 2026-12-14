"""The ``reflex-operator`` ASGI app, port 8472 (spec 1.2, 1.3, 5.2, 5.9, 5.10, 5.11)
[REQ-SEC-001, REQ-SEC-005, REQ-UI-001, REQ-CISO-002, REQ-CISO-019, REQ-CISO-020].

Run as ``uvicorn reflex.web.operator_app:app`` with one worker, published only
on ``127.0.0.1:8472`` and reached through an SSH forward. Only operator pages
and the operator API are mounted here; machine routes live in
``machine_app``, so each app answers 404 for the other's paths `[REQ-SEC-001]`.

Middleware order on every request (5.9.1), outermost first:

1. request ID (``X-Request-Id``, bound to the log context);
2. security headers on every response, errors and static files included;
3. ``Host`` check: exactly ``127.0.0.1:8472`` or ``localhost:8472``, else the
   400 page (``/livez`` and ``/healthz`` included);
4. the page guard: an unhandled exception becomes the generic 500 page with
   the request ID and no traceback (REQ-CISO-019), and a rotated session
   cookie (5.9.2) is added to every response;
5. the route: session load (5.9.2), then its role check (5.10.1).

Startup (when uvicorn first reads ``app``): settings and the operator secrets
(exit 78 on error), the session secret checked against the 5.3.1 single-key
shape, and the default-gateway check of 5.9.4 step 2 (exit 78 with
``operator_gateway_mismatch``). The asyncio pool and the auth-failure summary
task start in the lifespan. ``GET /livez`` and ``GET /healthz`` come from the
shared :data:`reflex.web.common.health_router`.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import sys
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from typing import Any, Final

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from psycopg_pool import AsyncConnectionPool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from reflex import logs
from reflex.config import (
    OperatorSecrets,
    Settings,
    load_operator_secrets,
    load_or_exit,
    load_settings,
)
from reflex.constants import EX_CONFIG
from reflex.crypto import keyring
from reflex.db.pool import open_async_pool
from reflex.logs import AuthFailureSampler
from reflex.web import auth, routes_operator
from reflex.web.common import (
    HealthState,
    HostCheckMiddleware,
    RequestIdMiddleware,
    SecurityHeadersMiddleware,
    auth_summary_loop,
    health_router,
    new_request_id,
)

SERVICE_NAME: Final = "reflex-operator"
ALLOWED_HOSTS: Final = ("127.0.0.1:8472", "localhost:8472")
SECURITY_HEADERS: Final = (
    ("Content-Security-Policy",
     "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self';"
     " connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
)

log = logging.getLogger("reflex.web.operator")


@dataclass
class OperatorContext:
    """Everything the operator routes read from ``app.state.operator``."""

    settings: Settings
    session_secret: bytes = field(repr=False)
    db_password: str = field(repr=False)
    verifier: auth.Verifier
    throttle: auth.SourceThrottle
    sampler: AuthFailureSampler = field(default_factory=AuthFailureSampler)
    clock: Callable[[], float] = time.time
    pool: AsyncConnectionPool | None = None

    def db(self) -> AsyncConnectionPool:
        if self.pool is None:
            raise RuntimeError("the operator connection pool is not open")
        return self.pool


def _request_id(scope: Scope) -> str:
    value = (scope.get("state") or {}).get("request_id")
    return value if isinstance(value, str) else new_request_id()


async def _send_page(send: Send, status_code: int, body: str) -> None:
    response = HTMLResponse(body, status_code=status_code)
    await send({"type": "http.response.start", "status": status_code,
                "headers": response.raw_headers})
    await send({"type": "http.response.body", "body": response.body})


async def bad_host(scope: Scope, receive: Receive, send: Send) -> None:
    """The 400 error page for a rejected ``Host`` header (5.9.1 step 2)."""
    logs.log_event(log, "bad_host", logging.WARNING, path=scope.get("path", ""))
    await _send_page(send, 400, routes_operator.error_body(400, _request_id(scope)))


class PageGuardMiddleware:
    """Innermost guard: the generic 500 page, and the rotated session cookie.

    An unhandled exception becomes the 500 page; the guard sits inside the
    header and request-ID middleware, so that response still carries the
    security headers and ``X-Request-Id`` (5.9.1, ADV-WEB-21). When the session
    load rotated the session (5.9.2), the new cookie is added to whatever
    response the request ends with, a 403 included.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                rotated = (scope.get("state") or {}).get(routes_operator.ROTATED_COOKIE_STATE)
                if rotated:
                    headers = list(message.get("headers", []))
                    headers.append((b"set-cookie", rotated.encode("latin-1")))
                    message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        except Exception as exc:
            logs.log_event(log, "internal_error", logging.ERROR, path=scope.get("path", ""),
                           error=type(exc).__name__,
                           sqlstate=getattr(exc, "sqlstate", None) or "")
            if started:
                raise
            await _send_page(send, 500, routes_operator.error_body(500, _request_id(scope)))


async def _http_error(request: Request, exc: StarletteHTTPException) -> HTMLResponse:
    # Codes without a fixed sentence, 405 included (a GET on a POST-only route,
    # ADV-WEB-06), are answered like an unknown path.
    code = exc.status_code if exc.status_code in routes_operator.ERROR_TEXT else 404
    return routes_operator.error_page(request, code)


async def _validation_error(request: Request, exc: RequestValidationError) -> HTMLResponse:
    return routes_operator.error_page(request, 400)


def create_app(ctx: OperatorContext, *, pool: AsyncConnectionPool | None = None) -> FastAPI:
    """Build the operator app. A given ``pool`` is used as is (tests); else one is opened."""
    ctx.pool = pool

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        owned = ctx.pool is None
        if owned:
            ctx.pool = await open_async_pool(ctx.settings, password=ctx.db_password,
                                             name=SERVICE_NAME)
        summary = asyncio.create_task(auth_summary_loop(ctx.sampler))
        try:
            yield
        finally:
            summary.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await summary
            if owned and ctx.pool is not None:
                await ctx.pool.close()
                ctx.pool = None

    app = FastAPI(title=SERVICE_NAME, docs_url=None, redoc_url=None, openapi_url=None,
                  debug=False, lifespan=lifespan)
    # Starlette wraps the last-added middleware outermost: add innermost first.
    app.add_middleware(PageGuardMiddleware)
    app.add_middleware(HostCheckMiddleware, allowed=ALLOWED_HOSTS, reject=bad_host)
    app.add_middleware(SecurityHeadersMiddleware, headers=SECURITY_HEADERS)
    app.add_middleware(RequestIdMiddleware)
    app.add_exception_handler(StarletteHTTPException, _http_error)  # type: ignore[arg-type]
    app.add_exception_handler(RequestValidationError, _validation_error)  # type: ignore[arg-type]
    app.state.operator = ctx
    app.state.health = HealthState(pool=lambda: ctx.pool, test_mode=ctx.settings.test_mode)
    app.include_router(routes_operator.router)
    app.include_router(health_router)
    app.mount("/static", StaticFiles(directory=str(routes_operator.STATIC_DIR)), name="static")
    return app


def session_key(secrets: OperatorSecrets) -> bytes:
    """The session secret in the 5.3.1 single-key shape, registered for redaction (5.9.3)."""
    key = keyring.parse_single(secrets.session_secret, name="session_secret")
    logs.register_secret_value(key.decode("ascii"))
    return key


def check_gateway_or_exit(settings: Settings) -> None:
    """5.9.4 step 2: exit 78 with ``operator_gateway_mismatch`` on a changed network."""
    try:
        auth.check_forward_gateway(settings.operator_forward_gateway, auth.PROC_NET_ROUTE)
    except auth.GatewayMismatch as exc:
        logs.log_event(log, "operator_gateway_mismatch", logging.CRITICAL, detail=str(exc),
                       expected=str(settings.operator_forward_gateway))
        sys.exit(EX_CONFIG)


def build_from_env() -> FastAPI:
    """Production startup: configuration and secrets (exit 78), gateway check, app."""
    logs.configure(SERVICE_NAME)
    settings = load_or_exit(load_settings)
    secrets = load_or_exit(load_operator_secrets, settings)
    key = load_or_exit(session_key, secrets)
    check_gateway_or_exit(settings)
    ctx = OperatorContext(settings=settings, session_secret=key,
                          db_password=secrets.db_app_password, verifier=auth.Verifier(),
                          throttle=auth.SourceThrottle(settings.operator_forward_gateway))
    return create_app(ctx)


def __getattr__(name: str) -> Any:
    # ``uvicorn reflex.web.operator_app:app`` reads ``app`` once; building it lazily
    # keeps importing this module free of configuration and database access.
    if name == "app":
        built = build_from_env()
        globals()["app"] = built
        return built
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
