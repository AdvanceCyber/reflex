"""Optional enrichment of new proposals (spec 6.9) [REQ-PB-006, REQ-PB-007, REQ-SEC-016,
REQ-CISO-011].

Runs in the worker's enrichment task (:class:`EnrichmentTask`), never on the
intake path and never inside a transaction that holds the ledger lock
`[REQ-PB-007]`:

- trigger: ``LISTEN reflex_enrich`` (payload ``run_id``, sent after the T1
  commit) on a dedicated connection, plus a 30 s sweep of ``proposed`` runs
  with ``enrichment IS NULL`` created in the last 15 minutes;
- a provider is enabled only when its key file is non-empty; with both files
  empty the task makes no outbound request at all `[REQ-PB-006]`;
- cache ``enrichment_cache (provider, ip)``: a row with ``expires_at > now()``
  is used without a call; new results are stored with ``expires_at =
  fetched_at + 24 h``;
- HTTP: one ``httpx.AsyncClient(timeout=3.0, follow_redirects=False)`` per
  provider; any error, timeout, non-200 or redirect leaves that provider's
  field absent and logs ``enrichment_error provider=<p> class=<c>``; the key is
  sent only in its header and never logged.

The result is written with ``UPDATE reflex.runs SET enrichment = $json`` (not a
snapshot column, not a state change, so no ledger entry) while the run is still
``proposed``: the ``runs_guard`` trigger moves ``updated_at`` on every UPDATE,
and a write after a terminal transition would shift the 900 s cooldown that
starts at it (A-47). When a provider produced a field, the card's
``Enrichment:`` line is edited (priority 1). Enrichment never writes a
decision, never changes a state and never suppresses a proposal.

Provider endpoints and field names follow the providers' public documentation
(AbuseIPDB APIv2 ``/check``, GreyNoise Community v3): VERIFY at the first live
call (QA G-17; the providers ship disabled under the D-011 waiver).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

import httpx
import psycopg
from psycopg import sql
from psycopg_pool import AsyncConnectionPool

from reflex import logs
from reflex.db.pool import connect_async
from reflex.ledger.canonical import format_timestamp
from reflex.services.clock import db_now_async, now_sql
from reflex.telegram import cards

log = logging.getLogger("reflex.enrichment")

CHANNEL: Final = "reflex_enrich"
HTTP_TIMEOUT_S: Final = 3.0
CACHE_TTL_S: Final = 24 * 3600
SWEEP_INTERVAL_S: Final = 30.0
SWEEP_WINDOW_S: Final = 15 * 60
LISTEN_POLL_S: Final = 1.0
NAME_MAX: Final = 256
CLASSIFICATION_MAX: Final = 64
ABUSEIPDB: Final = "abuseipdb"
GREYNOISE: Final = "greynoise"
ABUSEIPDB_URL: Final = "https://api.abuseipdb.com/api/v2/check"
GREYNOISE_URL: Final = "https://api.greynoise.io/v3/community/{ip}"


class ProviderError(Exception):
    """A provider answer that cannot be used; ``cls`` is the logged class."""

    def __init__(self, cls: str) -> None:
        super().__init__(cls)
        self.cls = cls


# --------------------------------------------------------------------------
# Providers
# --------------------------------------------------------------------------
def _int(value: Any, lo: int, high: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < lo \
            or (high is not None and value > high):
        raise ProviderError("bad_field")
    return value


def parse_abuseipdb(body: Any) -> dict[str, Any]:
    """``data.abuseConfidenceScore`` (0-100) and ``data.totalReports`` (≥ 0)."""
    data = body.get("data") if isinstance(body, Mapping) else None
    if not isinstance(data, Mapping):
        raise ProviderError("bad_body")
    return {"score": _int(data.get("abuseConfidenceScore"), 0, 100),
            "reports": _int(data.get("totalReports"), 0)}


def parse_greynoise(body: Any) -> dict[str, Any]:
    """``classification``, ``noise``, ``riot`` and ``name`` (untrusted, kept as text)."""
    if not isinstance(body, Mapping):
        raise ProviderError("bad_body")
    classification, noise, riot = body.get("classification"), body.get("noise"), body.get("riot")
    name = body.get("name", "")
    if not isinstance(classification, str) or not isinstance(noise, bool) \
            or not isinstance(riot, bool) or not isinstance(name, str):
        raise ProviderError("bad_field")
    return {"classification": classification[:CLASSIFICATION_MAX], "noise": noise,
            "riot": riot, "name": name[:NAME_MAX]}


@dataclass(frozen=True)
class Provider:
    """One enrichment provider with its key (never logged)."""

    name: str
    key: str = field(repr=False)

    def request(self, ip: str) -> tuple[str, dict[str, str], dict[str, str]]:
        """``(url, params, headers)`` of the lookup."""
        if self.name == ABUSEIPDB:
            return (ABUSEIPDB_URL, {"ipAddress": ip, "maxAgeInDays": "90"},
                    {"Key": self.key, "Accept": "application/json"})
        if self.name == GREYNOISE:
            return GREYNOISE_URL.format(ip=ip), {}, {"key": self.key,
                                                     "Accept": "application/json"}
        raise ValueError(f"unknown provider {self.name!r}")

    def parse(self, body: Any) -> dict[str, Any]:
        return parse_abuseipdb(body) if self.name == ABUSEIPDB else parse_greynoise(body)


def enabled_providers(abuseipdb_key: str | None, greynoise_key: str | None) -> list[Provider]:
    """Providers whose key file is non-empty (``None`` is an empty file, spec 1.3)."""
    out = []
    if abuseipdb_key:
        out.append(Provider(ABUSEIPDB, abuseipdb_key))
    if greynoise_key:
        out.append(Provider(GREYNOISE, greynoise_key))
    return out


ClientFactory = Callable[[], httpx.AsyncClient]


def default_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=HTTP_TIMEOUT_S, follow_redirects=False)


async def lookup(provider: Provider, ip: str, client_factory: ClientFactory = default_client
                 ) -> dict[str, Any] | None:
    """One provider call; ``None`` (and an ``enrichment_error`` log) on any failure."""
    url, params, headers = provider.request(ip)
    try:
        async with client_factory() as client:
            resp = await asyncio.wait_for(client.get(url, params=params, headers=headers),
                                          HTTP_TIMEOUT_S + 0.5)
        if resp.is_redirect:
            raise ProviderError("redirect")
        if resp.status_code != 200:
            raise ProviderError(f"http_{resp.status_code}")
        try:
            body = resp.json()
        except ValueError:
            raise ProviderError("bad_json") from None
        return provider.parse(body)
    except ProviderError as exc:
        cls = exc.cls
    except (TimeoutError, httpx.TimeoutException):
        cls = "timeout"
    except httpx.HTTPError as exc:
        cls = type(exc).__name__
    logs.log_event(log, "enrichment_error", logging.WARNING, provider=provider.name,
                   **{"class": cls})
    return None


# --------------------------------------------------------------------------
# Database steps (no ledger lock is ever taken here)
# --------------------------------------------------------------------------
_RUN_SQL: Final = "SELECT state, srcip, enrichment FROM reflex.runs WHERE id = %s"


def _cache_get_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT result, fetched_at FROM reflex.enrichment_cache WHERE provider = %s"
        " AND ip = %s::inet"
        " AND expires_at > {now}"
    ).format(now=now_sql(test_mode))


_CACHE_PUT_SQL: Final = (
    "INSERT INTO reflex.enrichment_cache (provider, ip, result, fetched_at, expires_at)"
    " VALUES (%s, %s::inet, %s::jsonb, %s, %s + make_interval(secs => %s))"
    " ON CONFLICT (provider, ip) DO UPDATE SET result = EXCLUDED.result,"
    " fetched_at = EXCLUDED.fetched_at, expires_at = EXCLUDED.expires_at"
)
_LOCK_RUN_SQL: Final = (
    "SELECT state, enrichment FROM reflex.runs WHERE id = %s FOR UPDATE"
)
_UPDATE_RUN_SQL: Final = "UPDATE reflex.runs SET enrichment = %s::jsonb WHERE id = %s"
_CARD_SQL: Final = (
    "SELECT id, desired_text, priority FROM reflex.telegram_messages"
    " WHERE run_id = %s AND kind = 'card' FOR UPDATE"
)
_CARD_EDIT_SQL: Final = (
    "UPDATE reflex.telegram_messages SET desired_text = %s,"
    " desired_version = desired_version + 1, priority = least(priority, 1),"
    " next_attempt_at = now(), updated_at = now() WHERE id = %s"
)


def _due_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT id FROM reflex.runs WHERE state = 'proposed' AND enrichment IS NULL"
        " AND created_at > {now} - make_interval(secs => %s) ORDER BY created_at LIMIT 50"
    ).format(now=now_sql(test_mode))


async def _cached(pool: AsyncConnectionPool, provider: str, ip: str, test_mode: bool
                  ) -> dict[str, Any] | None:
    async with pool.connection() as conn:
        cur = await conn.execute(_cache_get_sql(test_mode), (provider, ip))
        row = await cur.fetchone()
    if row is None or not isinstance(row[0], Mapping):
        return None
    # The 6.9 shape carries fetched_at; the cache keeps it in its own column.
    return {**row[0], "fetched_at": format_timestamp(row[1])}


async def _store(pool: AsyncConnectionPool, provider: str, ip: str, result: Mapping[str, Any],
                 test_mode: bool) -> str:
    async with pool.connection() as conn, conn.transaction():
        now = await db_now_async(conn, test_mode)
        await conn.execute(_CACHE_PUT_SQL, (provider, ip, json.dumps(dict(result)), now, now,
                                            CACHE_TTL_S))
    return format_timestamp(now)


async def enrich_run(pool: AsyncConnectionPool, run_id: str, providers: Sequence[Provider], *,
                     test_mode: bool, client_factory: ClientFactory = default_client
                     ) -> dict[str, Any] | None:
    """Enrich one ``proposed`` run; returns what was written, or ``None`` when nothing was."""
    if not providers:
        return None
    async with pool.connection() as conn:
        cur = await conn.execute(_RUN_SQL, (run_id,))
        row = await cur.fetchone()
    if row is None or row[0] != "proposed" or row[2] is not None:
        return None
    ip = str(row[1])
    result: dict[str, Any] = {}
    for provider in providers:
        cached = await _cached(pool, provider.name, ip, test_mode)
        if cached is not None:
            result[provider.name] = cached
            continue
        fields = await lookup(provider, ip, client_factory)  # no transaction is open here
        if fields is None:
            continue
        fields["fetched_at"] = await _store(pool, provider.name, ip, fields, test_mode)
        result[provider.name] = fields
    async with pool.connection() as conn, conn.transaction():
        cur = await conn.execute(_LOCK_RUN_SQL, (run_id,))
        locked = await cur.fetchone()
        if locked is None or locked[0] != "proposed" or locked[1] is not None:
            return None
        await conn.execute(_UPDATE_RUN_SQL, (json.dumps(result), run_id))
        if result:
            cur = await conn.execute(_CARD_SQL, (run_id,))
            card = await cur.fetchone()
            if card is not None:
                edited = cards.with_enrichment(card[1], result)
                if edited != card[1]:
                    await conn.execute(_CARD_EDIT_SQL, (edited, card[0]))
    logs.log_event(log, "run_enriched", logging.INFO, run_id=run_id,
                   providers=",".join(sorted(result)) or "none")
    return result


async def due_run_ids(pool: AsyncConnectionPool, *, test_mode: bool) -> list[str]:
    """The 30 s sweep: ``proposed`` runs without enrichment created in the last 15 min."""
    async with pool.connection() as conn:
        cur = await conn.execute(_due_sql(test_mode), (SWEEP_WINDOW_S,))
        return [str(r[0]) for r in await cur.fetchall()]


# --------------------------------------------------------------------------
# The worker task
# --------------------------------------------------------------------------
Listener = Callable[[], Awaitable[psycopg.AsyncConnection]]


class EnrichmentTask:
    """``LISTEN reflex_enrich`` plus the 30 s sweep; idle (no listener, no request) without
    providers."""

    def __init__(self, providers: Sequence[Provider], *, password: str,
                 client_factory: ClientFactory = default_client,
                 sweep_interval_s: float = SWEEP_INTERVAL_S) -> None:
        self.providers = list(providers)
        self.password = password
        self.client_factory = client_factory
        self.sweep_interval_s = sweep_interval_s

    async def _handle(self, ctx: Any, run_id: str) -> None:
        try:
            run_id = str(uuid.UUID(run_id))
        except ValueError:
            logs.log_event(log, "enrichment_bad_notify", logging.WARNING)
            return
        try:
            await enrich_run(ctx.pool, run_id, self.providers, test_mode=ctx.test_mode,
                             client_factory=self.client_factory)
        except psycopg.Error as exc:
            logs.log_event(log, "enrichment_db_error", logging.WARNING, run_id=run_id,
                           error=type(exc).__name__)

    async def run(self, ctx: Any, stop: asyncio.Event) -> None:
        with logs.task("enrichment"):
            if not self.providers:
                logs.log_event(log, "enrichment_disabled", logging.INFO)
                await stop.wait()
                return
            conn = await connect_async(ctx.settings, password=self.password,
                                       application_name="reflex-worker-enrich",
                                       autocommit=True)
            try:
                await conn.execute(sql.SQL("LISTEN {}").format(sql.Identifier(CHANNEL)))
                loop = asyncio.get_running_loop()
                next_sweep = loop.time()
                while not stop.is_set():
                    if loop.time() >= next_sweep:
                        for run_id in await due_run_ids(ctx.pool, test_mode=ctx.test_mode):
                            await self._handle(ctx, run_id)
                        next_sweep = loop.time() + self.sweep_interval_s
                    async for note in conn.notifies(timeout=LISTEN_POLL_S):
                        await self._handle(ctx, note.payload[:64])
            finally:
                with contextlib.suppress(psycopg.Error, OSError):
                    await conn.close()


def make_duty(abuseipdb_key: str | None, greynoise_key: str | None, *, password: str
              ) -> Callable[[Any, asyncio.Event], Awaitable[None]]:
    """The worker duty for :class:`reflex.worker.main.Worker` ``extra_duties``."""
    task = EnrichmentTask(enabled_providers(abuseipdb_key, greynoise_key), password=password)
    return task.run
