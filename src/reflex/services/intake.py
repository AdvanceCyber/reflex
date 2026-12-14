"""Intake: body checks, schema, and the intake transaction (spec 5.4.2 steps 4-8, 5.4.4).

[REQ-INTAKE-001..005, REQ-INTAKE-008, REQ-SEC-012, REQ-CISO-019, REQ-CISO-034, REQ-LED-003]

The HTTP-level checks (headers, size, MAC) run in
:mod:`reflex.web.routes_machine`; this module holds what follows them:

- :func:`parse_body` (step 4): strict JSON (no ``NaN``/``Infinity``), a top-level
  object, nesting depth at most 64. Values PostgreSQL cannot store (U+0000 and
  lone surrogates in strings or keys, numbers that overflow to infinity) are
  refused here too, so such a body is a permanent 422 for the sender rather
  than a 500 that would be retried for ever;
- :func:`manager_mismatch` (step 5): the key binding of 5.3.3;
- :func:`validate` (step 6): :class:`reflex.web.models.WazuhAlert` plus the
  ``data.srcip`` classification of :mod:`reflex.domain.ip`; failures carry the
  field names only, never values;
- :func:`ingest` (step 8): one ``READ COMMITTED`` transaction per request,
  exactly the seven steps of 5.4.4.

Deduplication is on (tenant, manager name, Wazuh ``id``): the redelivery path
of ``custom-reflex``'s spool (spec 9.3) gets 200 ``duplicate:true`` with no new
row and no ledger entry `[REQ-INTAKE-002]`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib
import json
import logging
import math
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final
from uuid import UUID

import psycopg
from psycopg import errors, sql
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool
from pydantic import ValidationError

from reflex import logs
from reflex.config import ConfigError, IntakeBinding, Settings
from reflex.constants import EV_ALERT_RECEIVED, EV_INCIDENT_OPENED
from reflex.db.tx import transaction_async
from reflex.domain.ip import SrcIp, parse_srcip
from reflex.ledger.append import append_events_async
from reflex.ledger.events import Event
from reflex.services import clock
from reflex.services.grouping import GroupKey, group_key, lock_group
from reflex.services.incidents import attach_alert, find_or_open
from reflex.web.models import WazuhAlert

log = logging.getLogger("reflex.intake")

MAX_DEPTH: Final = 64
ACTOR_TYPE: Final = "machine"
ENRICH_CHANNEL: Final = "reflex_enrich"
P1_KEY: Final = "P1"

_TENANTS_SQL: Final = "SELECT slug, id FROM reflex.tenants"
_DUPLICATE_SQL: Final = (
    "SELECT id, incident_id FROM reflex.alerts"
    " WHERE tenant_id = %s AND manager_name = %s AND wazuh_alert_id = %s"
)
_P1_ENABLED_SQL: Final = (
    "SELECT tp.enabled FROM reflex.tenant_playbooks tp"
    " JOIN reflex.playbooks p ON p.id = tp.playbook_id"
    " WHERE tp.tenant_id = %s AND p.key = %s"
)
_INSERT_ALERT_SQL: Final = (
    "INSERT INTO reflex.alerts (tenant_id, incident_id, manager_name, wazuh_alert_id,"
    " wazuh_timestamp, rule_id, rule_level, rule_description, agent_id, agent_name,"
    " srcip, srcip_raw, srcip_invalid, raw, raw_sha256, received_at)"
    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::inet, %s, %s, %s, %s, %s)"
    " RETURNING id"
)
_NOTIFY_SQL: Final = "SELECT pg_notify(%s, %s)"


# --------------------------------------------------------------------------
# Key bindings resolved against the database (5.3.3)
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class ResolvedBinding:
    """An intake kid's binding with the tenant's UUID."""

    kid: str
    tenant_id: str
    tenant_slug: str
    manager: str


def resolve_bindings(
    bindings: Mapping[str, IntakeBinding], tenant_ids: Mapping[str, Any]
) -> dict[str, ResolvedBinding]:
    """Map every kid to its tenant UUID; an unknown tenant slug is a ConfigError (exit 78)."""
    resolved: dict[str, ResolvedBinding] = {}
    for kid, binding in bindings.items():
        tenant_id = tenant_ids.get(binding.tenant)
        if tenant_id is None:
            raise ConfigError(
                f"REFLEX_INTAKE_KEY_BINDINGS: {kid} names unknown tenant slug {binding.tenant!r}"
            )
        resolved[kid] = ResolvedBinding(kid, str(tenant_id), binding.tenant, binding.manager)
    return resolved


def load_tenant_ids(conn: psycopg.Connection) -> dict[str, str]:
    """``slug -> id`` for every tenant (startup check of 5.3.3)."""
    return {slug: str(tid) for slug, tid in conn.execute(_TENANTS_SQL).fetchall()}


# --------------------------------------------------------------------------
# Step 4: body
# --------------------------------------------------------------------------
class InvalidBody(ValueError):
    """The body is not a storable JSON object (422 ``fields:["body"]``)."""


def _reject_constant(name: str) -> Any:
    raise InvalidBody(f"non-finite number {name}")


def _storable(text: str) -> bool:
    if "\x00" in text:
        return False
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _check_tree(root: Any) -> None:
    """Depth ≤ 64 (the top-level object is depth 1) and storable strings, iteratively."""
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            if depth > MAX_DEPTH:
                raise InvalidBody("nesting too deep")
            for key, value in node.items():
                if not _storable(key):
                    raise InvalidBody("unstorable key")
                stack.append((value, depth + 1))
        elif isinstance(node, list):
            if depth > MAX_DEPTH:
                raise InvalidBody("nesting too deep")
            stack.extend((value, depth + 1) for value in node)
        elif isinstance(node, str) and not _storable(node):
            raise InvalidBody("unstorable string")
        elif isinstance(node, float) and not math.isfinite(node):
            raise InvalidBody("non-finite number")  # e.g. 1e400 overflows to inf


def parse_body(body: bytes) -> dict[str, Any]:
    """Step 4 of 5.4.2: strict JSON object, depth ≤ 64. Raises :class:`InvalidBody`."""
    try:
        text = body.decode("utf-8")
        parsed = json.loads(text, parse_constant=_reject_constant)
    except InvalidBody:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise InvalidBody("not JSON") from None
    if not isinstance(parsed, dict):
        raise InvalidBody("top level is not an object")
    _check_tree(parsed)
    return parsed


# --------------------------------------------------------------------------
# Steps 5 and 6: binding and schema
# --------------------------------------------------------------------------
def manager_mismatch(parsed: Mapping[str, Any], expected: str) -> bool:
    """Step 5: ``manager.name``, when it is a string, must equal the kid's bound manager."""
    manager = parsed.get("manager")
    name = manager.get("name") if isinstance(manager, dict) else None
    return isinstance(name, str) and name != expected


class InvalidFields(ValueError):
    """Schema failure; ``fields`` holds the failing field names only (REQ-CISO-019)."""

    def __init__(self, fields: list[str]) -> None:
        super().__init__("invalid fields")
        self.fields = fields


def _field_names(exc: ValidationError) -> list[str]:
    names: list[str] = []
    for err in exc.errors(include_url=False, include_input=False, include_context=False):
        name = ".".join(str(part) for part in err["loc"]) or "body"
        if name not in names:
            names.append(name)
    return names


def validate(parsed: Mapping[str, Any]) -> tuple[WazuhAlert, SrcIp]:
    """Step 6: the 5.4.3 schema and the ``data.srcip`` classification."""
    try:
        alert = WazuhAlert.model_validate(parsed)
    except ValidationError as exc:
        raise InvalidFields(_field_names(exc)) from None
    data = parsed.get("data")
    if isinstance(data, dict) and "srcip" in data:
        srcip = parse_srcip(True, data["srcip"])
    else:
        srcip = parse_srcip(False)
    return alert, srcip


# --------------------------------------------------------------------------
# Step 8: the transaction (5.4.4)
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class IntakeRequest:
    """One authenticated, validated alert ready for the transaction."""

    binding: ResolvedBinding
    alert: WazuhAlert
    srcip: SrcIp
    parsed: Mapping[str, Any]
    raw_sha256: bytes

    @classmethod
    def build(
        cls, binding: ResolvedBinding, alert: WazuhAlert, srcip: SrcIp,
        parsed: Mapping[str, Any], body: bytes,
    ) -> IntakeRequest:
        return cls(binding, alert, srcip, parsed, hashlib.sha256(body).digest())


@dataclass(frozen=True)
class IngestResult:
    """What the transaction did; ``duplicate`` results wrote nothing."""

    alert_id: UUID
    incident_id: UUID
    duplicate: bool
    run_id: UUID | None = None

    def body(self) -> dict[str, Any]:
        return {"alert_id": str(self.alert_id), "incident_id": str(self.incident_id),
                "duplicate": self.duplicate}


@dataclass(frozen=True)
class ProposalContext:
    """What T1 (spec 4.2, 10.3) needs from the intake transaction."""

    tenant_id: str
    alert_id: UUID
    incident_id: UUID
    alert: WazuhAlert
    srcip: SrcIp
    received_at: dt.datetime
    test_mode: bool
    # The process settings (test-agent pin, approval chat) and the ledger actor (WP-12).
    settings: Settings | None = None
    actor_id: str = "intake"


@dataclass(frozen=True)
class ProposalOutcome:
    """T1's result: the ledger event (``proposal_created`` or ``proposal_skipped``)."""

    event: Event
    run_id: UUID | None


ProposalHook = Callable[[psycopg.AsyncConnection, ProposalContext], Awaitable[ProposalOutcome]]

PROPOSAL_MODULE: Final = "reflex.services.proposal"
PROPOSAL_FUNCTION: Final = "run_t1_async"


async def default_proposal_hook(
    conn: psycopg.AsyncConnection, ctx: ProposalContext
) -> ProposalOutcome:
    """Run T1 through ``reflex.services.proposal.run_t1_async`` (WP-12, spec 10.3).

    Reached only when P1 is enabled for the tenant and the alert has a valid
    srcip. If the proposal service is not installed the call raises, so the
    whole intake transaction rolls back (500, the alert stays spooled on the manager):
    an enabled playbook never silently skips its checks.
    """
    module = importlib.import_module(PROPOSAL_MODULE)
    func: ProposalHook = getattr(module, PROPOSAL_FUNCTION)
    return await func(conn, ctx)


class _Duplicate(Exception):
    """Raised inside the transaction to roll it back and answer 200 duplicate."""

    def __init__(self, result: IngestResult) -> None:
        super().__init__("duplicate")
        self.result = result


async def _find_duplicate(
    conn: psycopg.AsyncConnection, req: IntakeRequest
) -> IngestResult | None:
    cur = await conn.execute(
        _DUPLICATE_SQL, (req.binding.tenant_id, req.alert.manager.name, req.alert.id)
    )
    row = await cur.fetchone()
    if row is None:
        return None
    return IngestResult(alert_id=row[0], incident_id=row[1], duplicate=True)


async def _p1_enabled(conn: psycopg.AsyncConnection, tenant_id: str) -> bool:
    cur = await conn.execute(_P1_ENABLED_SQL, (tenant_id, P1_KEY))
    row = await cur.fetchone()
    return bool(row and row[0])


def _received_event(req: IntakeRequest, alert_id: UUID, incident_id: UUID) -> Event:
    a = req.alert
    return Event(
        event_type=EV_ALERT_RECEIVED,
        tenant_id=req.binding.tenant_id,
        actor_type=ACTOR_TYPE,
        actor_id=f"intake:{req.binding.kid}",
        subject={"alert_id": alert_id, "incident_id": incident_id},
        payload={
            "wazuh_alert_id": a.id,
            "manager": a.manager.name,
            "rule_id": a.rule.id,
            "rule_level": a.rule.level,
            "agent_id": a.agent.id,
            "srcip": req.srcip.text or "",
            "srcip_invalid": 1 if req.srcip.invalid else 0,
            "raw_sha256": req.raw_sha256.hex(),
        },
    )


def _opened_event(req: IntakeRequest, incident_id: UUID, key: GroupKey) -> Event:
    return Event(
        event_type=EV_INCIDENT_OPENED,
        tenant_id=req.binding.tenant_id,
        actor_type=ACTOR_TYPE,
        actor_id=f"intake:{req.binding.kid}",
        subject={"incident_id": incident_id},
        payload={"group_key_type": key.kind, "group_key": key.text},
    )


async def _transaction(
    conn: psycopg.AsyncConnection,
    req: IntakeRequest,
    *,
    test_mode: bool,
    proposal_hook: ProposalHook,
    settings: Settings | None = None,
) -> IngestResult:
    a = req.alert
    tenant_id = req.binding.tenant_id
    cur = await conn.execute(sql.SQL("SELECT {}").format(clock.now_sql(test_mode)))
    row = await cur.fetchone()
    if row is None:
        raise RuntimeError("database time query returned no row")
    received_at: dt.datetime = row[0]

    # 1. Group key and grouping lock.
    key = group_key(req.srcip.address, a.rule.id, a.agent.id)
    await lock_group(conn, tenant_id, key)

    # 2. Duplicate check (the UNIQUE constraint is the backstop, see ingest()).
    duplicate = await _find_duplicate(conn, req)
    if duplicate is not None:
        raise _Duplicate(duplicate)

    # 3. Incident in the 900 s window, or a new one.
    incident = await find_or_open(conn, tenant_id, key, received_at, a.rule.level)

    # 4. Alert row, then the incident counters.
    cur = await conn.execute(
        _INSERT_ALERT_SQL,
        (tenant_id, incident.id, a.manager.name, a.id, a.wazuh_timestamp, a.rule.id,
         a.rule.level, a.rule.description, a.agent.id, a.agent.name, req.srcip.text,
         req.srcip.raw, req.srcip.invalid, Jsonb(req.parsed), req.raw_sha256, received_at),
    )
    row = await cur.fetchone()
    if row is None:
        raise RuntimeError("alert insert returned no row")
    alert_id: UUID = row[0]
    await attach_alert(conn, incident.id, received_at=received_at, level=a.rule.level,
                       rule_id=a.rule.id, agent_id=a.agent.id)

    # 5. T1 only with a valid srcip and P1 enabled for the tenant [REQ-INTAKE-008].
    events = [_received_event(req, alert_id, incident.id)]
    if incident.opened:
        events.append(_opened_event(req, incident.id, key))
    run_id: UUID | None = None
    if req.srcip.address is not None and await _p1_enabled(conn, tenant_id):
        outcome = await proposal_hook(
            conn,
            ProposalContext(tenant_id, alert_id, incident.id, a, req.srcip, received_at,
                            test_mode, settings=settings,
                            actor_id=f"intake:{req.binding.kid}"),
        )
        events.append(outcome.event)
        run_id = outcome.run_id

    # 6. Ledger append, in order; 7. the caller's context manager commits.
    await append_events_async(conn, events)
    return IngestResult(alert_id=alert_id, incident_id=incident.id, duplicate=False,
                        run_id=run_id)


async def _lookup_duplicate(pool: AsyncConnectionPool, req: IntakeRequest) -> IngestResult | None:
    async with transaction_async(pool) as conn:
        return await _find_duplicate(conn, req)


async def _notify_enrich(pool: AsyncConnectionPool, run_id: UUID) -> None:
    async with transaction_async(pool) as conn:
        await conn.execute(_NOTIFY_SQL, (ENRICH_CHANNEL, str(run_id)))


async def ingest(
    pool: AsyncConnectionPool,
    req: IntakeRequest,
    *,
    test_mode: bool = False,
    proposal_hook: ProposalHook = default_proposal_hook,
    settings: Settings | None = None,
) -> IngestResult:
    """Run the 5.4.4 transaction; any other exception propagates after the rollback."""
    with logs.bind(tenant=req.binding.tenant_slug):
        try:
            async with transaction_async(pool) as conn:
                result = await _transaction(conn, req, test_mode=test_mode,
                                            proposal_hook=proposal_hook, settings=settings)
        except _Duplicate as dup:
            return dup.result
        except errors.UniqueViolation:
            # A concurrent insert of the same (tenant, manager, id) under another
            # group key won the race: re-run the lookup and answer the same 200.
            found = await _lookup_duplicate(pool, req)
            if found is None:
                raise
            return found
        with logs.bind(incident_id=str(result.incident_id)):
            logs.log_event(log, "alert_received", logging.INFO, alert_id=str(result.alert_id),
                           rule_id=req.alert.rule.id, rule_level=req.alert.rule.level)
        if result.run_id is not None:
            try:
                await _notify_enrich(pool, result.run_id)
            except psycopg.Error as exc:
                # The alert and run are committed; answering 500 now would only
                # make the sender redeliver a duplicate. Enrichment is advisory.
                logs.log_event(log, "enrich_notify_failed", logging.WARNING,
                               run_id=str(result.run_id), error=type(exc).__name__)
        return result
