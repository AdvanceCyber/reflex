"""The ``reflex-machine`` ASGI app, port 8470 (spec 1.3, 5.2, 5.3.3) [REQ-SEC-001,
REQ-INTAKE-001, REQ-CISO-019, REQ-CISO-034].

Run as ``uvicorn reflex.web.machine_app:app``. Only machine routes are
mounted here; operator pages and API live in ``operator_app``, so each app
answers 404 for the other's paths `[REQ-SEC-001]`.

``GET /livez`` and ``GET /healthz`` (5.8.2) come from
:data:`reflex.web.common.health_router`, shared with ``operator_app``.

Machine routes: intake (5.4) and the engine claim and callback endpoints (5.6,
5.7), which verify n8n's tokens against the engine ring and the rollback token
against the rollback ring.

Startup (when uvicorn first reads ``app``): load settings and the machine
secrets (intake, engine and rollback rings), and resolve every intake key
binding against ``reflex.tenants``.
Any configuration error, a ring entry without a binding, or a binding that
names an unknown tenant slug exits the process with 78 (5.3.3). The asyncio
connection pool and the auth-failure summary task start in the lifespan.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI
from psycopg_pool import AsyncConnectionPool

from reflex import logs
from reflex.config import (
    MachineSecrets,
    Settings,
    load_machine_secrets,
    load_or_exit,
    load_settings,
)
from reflex.crypto.keyring import KeyRing
from reflex.db.pool import connect, open_async_pool
from reflex.logs import AuthFailureSampler
from reflex.services import intake
from reflex.services.intake import ProposalHook, ResolvedBinding
from reflex.web import routes_machine
from reflex.web.common import HealthState, auth_summary_loop, create_api, health_router

SERVICE_NAME = "reflex-machine"


@dataclass
class MachineContext:
    """Everything the machine routes read from ``app.state.machine``."""

    settings: Settings
    intake_ring: KeyRing
    bindings: Mapping[str, ResolvedBinding]
    engine_ring: KeyRing
    rollback_ring: KeyRing
    db_password: str = field(repr=False)
    sampler: AuthFailureSampler = field(default_factory=AuthFailureSampler)
    clock: Callable[[], float] = time.time
    proposal_hook: ProposalHook = intake.default_proposal_hook
    pool: AsyncConnectionPool | None = None


def create_app(ctx: MachineContext, *, pool: AsyncConnectionPool | None = None) -> FastAPI:
    """Build the machine app. A given ``pool`` is used as is (tests); else one is opened."""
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

    app = create_api(SERVICE_NAME, lifespan=lifespan)
    app.state.machine = ctx
    app.state.health = HealthState(pool=lambda: ctx.pool, test_mode=ctx.settings.test_mode)
    app.include_router(routes_machine.router)
    app.include_router(health_router)
    return app


def _resolve(settings: Settings, secrets: MachineSecrets) -> dict[str, ResolvedBinding]:
    with connect(settings, password=secrets.db_app_password,
                 application_name=SERVICE_NAME) as conn:
        tenant_ids = intake.load_tenant_ids(conn)
    return intake.resolve_bindings(settings.intake_key_bindings, tenant_ids)


def build_from_env() -> FastAPI:
    """Production startup: configuration (exit 78 on error), bindings, app."""
    logs.configure(SERVICE_NAME)
    settings = load_or_exit(load_settings)
    secrets = load_or_exit(load_machine_secrets, settings)
    bindings = load_or_exit(_resolve, settings, secrets)
    ctx = MachineContext(settings=settings, intake_ring=secrets.intake_ring,
                         bindings=bindings, engine_ring=secrets.engine_ring,
                         rollback_ring=secrets.rollback_ring,
                         db_password=secrets.db_app_password)
    return create_app(ctx)


def __getattr__(name: str) -> Any:
    # ``uvicorn reflex.web.machine_app:app`` reads ``app`` once; building it lazily
    # keeps importing this module free of configuration and database access.
    if name == "app":
        built = build_from_env()
        globals()["app"] = built
        return built
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
