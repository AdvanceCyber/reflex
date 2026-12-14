"""Playbook P1 proposal: REQ-PB-003 checks and T1 (spec 10.3, 4.2, 3.6, 6.7)
[REQ-PB-002..005, REQ-PB-009, REQ-PB-010, REQ-CISO-003, REQ-CISO-007, REQ-CISO-008,
REQ-CISO-009, REQ-CISO-032].

:func:`run_t1_async` is the intake hook (``reflex.services.intake.PROPOSAL_FUNCTION``).
It runs inside the intake transaction (5.4.4 step 5), only for an alert with a
valid srcip while P1 is enabled for the tenant, and:

1. takes the per-tenant proposal lock ``pg_advisory_xact_lock(21062,
   hashtext(tenant_id::text))`` (3.5);
2. runs the nine checks of 10.3 in order (:func:`check_async`) and stops at the
   first failure, returning ``proposal_skipped(<reason>)``;
3. otherwise, in a savepoint, stores the action snapshot (REQ-CISO-003), the
   ``proposed`` run, the ``pending`` approval (deadline = database time +
   ``approval_timeout_s`` of the published manifest) and the card row
   (priority 1), and returns ``proposal_created``. A ``unique_violation`` on
   ``runs_inflight_uq`` (only reachable if the lock rule is broken) rolls back
   to the savepoint and becomes ``proposal_skipped(already_in_flight)``.

Checks 1 to 5 (:func:`guard_checks_async`) are shared with revalidation
(:mod:`reflex.services.revalidation`), so both apply the same rules.

**Storm notice** (REQ-PB-009, 6.7): a ``rate_limited`` skip queues at most one
summary notice per tenant per 15 minutes. ``settings.storm_notice_last_at``
(tenant-scoped) holds ``{"at": <time of the last notice>, "suppressed": <k>}``;
each ``rate_limited`` skip inside the 15 minutes adds one to ``suppressed``,
and the next notice reports ``<n> = suppressed + 1``, the ``rate_limited``
entries since the previous notice. Both the counter and the notice are written
in the T1 transaction under the proposal lock, so the limit holds across
processes and restarts.

The ledger events are returned to the intake transaction, which appends them
after ``alert_received`` (and ``incident_opened``), lock last.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

import psycopg
from psycopg import errors, sql
from psycopg.rows import dict_row

from reflex.config import Settings
from reflex.constants import (
    ACTIVE_CAP_PER_AGENT,
    EV_PROPOSAL_CREATED,
    EV_PROPOSAL_SKIPPED,
    LOCK_CLASS_PROPOSAL,
    MANAGER_AGENT_ID,
    MAX_PENDING_APPROVALS_PER_TENANT,
    MESH_CIDR,
    RUN_ACTIVE,
    RUN_CALLBACK_TIMEOUT,
    RUN_COOLDOWN_STATES,
    RUN_INFLIGHT_STATES,
    SKIP_ACTIVE_CAP,
    SKIP_ALLOWLISTED,
    SKIP_ALREADY_IN_FLIGHT,
    SKIP_COOLDOWN,
    SKIP_DISPATCH_DISABLED,
    SKIP_NOT_GLOBAL,
    SKIP_RATE_LIMITED,
    SKIP_RULE_NOT_ELIGIBLE,
    SKIP_TARGET_NOT_ENABLED,
)
from reflex.db.tx import class_xact_lock_async, savepoint_async
from reflex.domain import action as action_mod
from reflex.domain.ip import IPAddress, canonical, srcip_key
from reflex.domain.manifest import Manifest
from reflex.domain.manifest import load as load_manifest
from reflex.ledger.canonical import format_timestamp
from reflex.ledger.events import Event
from reflex.services.clock import db_now_async, now_sql
from reflex.services.intake import ProposalContext, ProposalOutcome
from reflex.telegram import cards

P1_KEY: Final = "P1"
MESH_NETWORK: Final = ipaddress.ip_network(MESH_CIDR)
STORM_SETTING: Final = "storm_notice_last_at"
STORM_INTERVAL_S: Final = 900
STORM_NOTICE: Final = (
    "Reflex notice: {n} proposals skipped as rate_limited in the last 15 min"
    " (20 pending approvals reached)."
)
SWITCH_KEYS: Final = ("dispatch_enabled", "integrity_failed", "test_agent_gate",
                      "action_attestation")


# --------------------------------------------------------------------------
# Configuration reads
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Playbook:
    """A tenant's P1 row and its newest published version."""

    tenant_playbook_id: str
    enabled: bool
    block_duration_s: int
    target_agent_ids: tuple[str, ...]
    trigger_rule_ids: tuple[str, ...]
    playbook_version_id: str
    manifest: Manifest


@dataclass(frozen=True)
class Switches:
    """The deployment-wide settings the checks read (``None`` when a row is absent)."""

    dispatch_enabled: Any
    integrity_failed: Any
    test_agent_gate: Any
    action_attestation: Any

    @property
    def kill_switch_off(self) -> bool:
        """Check 1: dispatch enabled, no integrity failure, test-agent gate not failed."""
        gate = self.test_agent_gate if isinstance(self.test_agent_gate, Mapping) else {}
        return (self.dispatch_enabled is True and self.integrity_failed is not True
                and gate.get("failed") is not True)


_PLAYBOOK_SQL: Final = (
    "SELECT tp.id, tp.enabled, tp.block_duration_s, tp.target_agent_ids, tp.trigger_rule_ids,"
    " pv.id AS version_id, pv.manifest"
    " FROM reflex.tenant_playbooks tp JOIN reflex.playbooks p ON p.id = tp.playbook_id"
    " JOIN LATERAL (SELECT id, manifest FROM reflex.playbook_versions"
    "   WHERE playbook_id = p.id AND status = 'published' ORDER BY version DESC LIMIT 1) pv"
    "   ON true"
    " WHERE tp.tenant_id = %s AND p.key = %s"
)
_SWITCHES_SQL: Final = (
    "SELECT key, value FROM reflex.settings WHERE tenant_id IS NULL AND key = ANY(%s)"
)


async def load_playbook_async(conn: psycopg.AsyncConnection, tenant_id: str,
                              key: str = P1_KEY) -> Playbook | None:
    """The tenant's playbook row with its newest published, validated manifest."""
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_PLAYBOOK_SQL, (tenant_id, key))
        row = await cur.fetchone()
    if row is None:
        return None
    return Playbook(
        tenant_playbook_id=str(row["id"]), enabled=bool(row["enabled"]),
        block_duration_s=int(row["block_duration_s"]),
        target_agent_ids=tuple(row["target_agent_ids"]),
        trigger_rule_ids=tuple(row["trigger_rule_ids"]),
        playbook_version_id=str(row["version_id"]),
        manifest=load_manifest(row["manifest"]),
    )


async def load_switches_async(conn: psycopg.AsyncConnection) -> Switches:
    cur = await conn.execute(_SWITCHES_SQL, (list(SWITCH_KEYS),))
    values = dict(await cur.fetchall())
    return Switches(**{k: values.get(k) for k in SWITCH_KEYS})


# --------------------------------------------------------------------------
# Checks 1-5 (shared with revalidation, 10.3)
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Target:
    """What checks 2 to 5 examine: the alert's rule, the address and the agent."""

    rule_id: str
    address: IPAddress
    agent_id: str
    agent_name: str


_ALLOWLIST_SQL: Final = (
    "SELECT 1 FROM reflex.allowlist_entries WHERE tenant_id = %s AND cidr >>= %s::inet LIMIT 1"
)


def target_enabled(target: Target, playbook: Playbook, switches: Switches,
                   settings: Settings) -> bool:
    """Check 5 (REQ-CISO-007): in ``target_agent_ids``, not ``000``, and while
    ``action_attestation`` is false the pinned test agent under its pinned name."""
    if target.agent_id == MANAGER_AGENT_ID or target.agent_id not in playbook.target_agent_ids:
        return False
    if switches.action_attestation is True:
        return True
    return (settings.test_agent_id is not None and target.agent_id == settings.test_agent_id
            and target.agent_name == settings.test_agent_name)


async def guard_checks_async(conn: psycopg.AsyncConnection, tenant_id: str, target: Target,
                             playbook: Playbook, switches: Switches, settings: Settings
                             ) -> str | None:
    """REQ-PB-003 checks 1 to 5 in order; the first failing reason, or ``None``."""
    if not switches.kill_switch_off:
        return SKIP_DISPATCH_DISABLED
    if target.rule_id not in playbook.trigger_rule_ids:
        return SKIP_RULE_NOT_ELIGIBLE
    address = canonical(target.address)
    if not address.is_global:
        return SKIP_NOT_GLOBAL
    if address in MESH_NETWORK:
        return SKIP_ALLOWLISTED
    cur = await conn.execute(_ALLOWLIST_SQL, (tenant_id, str(address)))
    if await cur.fetchone() is not None:
        return SKIP_ALLOWLISTED
    if not target_enabled(target, playbook, switches, settings):
        return SKIP_TARGET_NOT_ENABLED
    return None


# --------------------------------------------------------------------------
# Checks 6-9
# --------------------------------------------------------------------------
_INFLIGHT_SQL: Final = (
    "SELECT 1 FROM reflex.runs WHERE tenant_id = %s AND srcip_key = %s AND state = ANY(%s)"
    " LIMIT 1"
)
_PENDING_SQL: Final = (
    "SELECT count(*) FROM reflex.approvals WHERE tenant_id = %s AND status = 'pending'"
)
_ACTIVE_SQL: Final = "SELECT count(*) FROM reflex.runs WHERE agent_id = %s AND state = ANY(%s)"


def _cooldown_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT 1 FROM reflex.runs WHERE tenant_id = %s AND srcip_key = %s AND state = ANY(%s)"
        " AND updated_at > {now} - make_interval(secs => %s) LIMIT 1"
    ).format(now=now_sql(test_mode))


async def check_async(conn: psycopg.AsyncConnection, tenant_id: str, target: Target,
                      playbook: Playbook, switches: Switches, settings: Settings, *,
                      test_mode: bool) -> str | None:
    """The nine checks of 10.3 in order; the first failing reason, or ``None``."""
    reason = await guard_checks_async(conn, tenant_id, target, playbook, switches, settings)
    if reason is not None:
        return reason
    key = srcip_key(target.address)
    cur = await conn.execute(_INFLIGHT_SQL, (tenant_id, key, list(RUN_INFLIGHT_STATES)))
    if await cur.fetchone() is not None:
        return SKIP_ALREADY_IN_FLIGHT
    cur = await conn.execute(_cooldown_sql(test_mode), (
        tenant_id, key, list(RUN_COOLDOWN_STATES), playbook.manifest.cooldown_s))
    if await cur.fetchone() is not None:
        return SKIP_COOLDOWN
    cur = await conn.execute(_PENDING_SQL, (tenant_id,))
    if (await cur.fetchone())[0] >= MAX_PENDING_APPROVALS_PER_TENANT:
        return SKIP_RATE_LIMITED
    cur = await conn.execute(_ACTIVE_SQL, (target.agent_id, [RUN_ACTIVE, RUN_CALLBACK_TIMEOUT]))
    if (await cur.fetchone())[0] >= ACTIVE_CAP_PER_AGENT:
        return SKIP_ACTIVE_CAP
    return None


# --------------------------------------------------------------------------
# Storm notice (REQ-PB-009, 6.7)
# --------------------------------------------------------------------------
_STORM_GET_SQL: Final = (
    "SELECT value FROM reflex.settings WHERE tenant_id = %s AND key = %s FOR UPDATE"
)
_STORM_PUT_SQL: Final = (
    "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
    " VALUES (%s, %s, %s::jsonb, %s)"
    " ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value,"
    " updated_at = now(), updated_by = EXCLUDED.updated_by"
)
_NOTICE_SQL: Final = (
    "INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id, desired_text, priority)"
    " VALUES (%s, 'notice', %s, %s, 2)"
)
STORM_ACTOR: Final = "system:storm"


def _parse_at(value: Any) -> dt.datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


async def record_rate_limited_async(conn: psycopg.AsyncConnection, tenant_id: str,
                                    chat_id: int, now: dt.datetime) -> int | None:
    """Count one ``rate_limited`` skip; queue the summary notice when 15 minutes have passed.

    Returns the notice's ``<n>`` when a notice was queued, else ``None``.
    """
    cur = await conn.execute(_STORM_GET_SQL, (tenant_id, STORM_SETTING))
    row = await cur.fetchone()
    value = row[0] if row is not None and isinstance(row[0], Mapping) else {}
    last_at = _parse_at(value.get("at"))
    suppressed = value.get("suppressed")
    suppressed = suppressed if isinstance(suppressed, int) and suppressed >= 0 else 0
    if last_at is not None and (now - last_at).total_seconds() < STORM_INTERVAL_S:
        new_value: dict[str, Any] = {"at": value.get("at"), "suppressed": suppressed + 1}
        await conn.execute(_STORM_PUT_SQL, (tenant_id, STORM_SETTING, json.dumps(new_value),
                                            STORM_ACTOR))
        return None
    n = suppressed + 1
    await conn.execute(_NOTICE_SQL, (tenant_id, chat_id, STORM_NOTICE.format(n=n)))
    await conn.execute(_STORM_PUT_SQL, (tenant_id, STORM_SETTING, json.dumps(
        {"at": format_timestamp(now), "suppressed": 0}), STORM_ACTOR))
    return n


# --------------------------------------------------------------------------
# T1
# --------------------------------------------------------------------------
_INSERT_RUN_SQL: Final = (
    "INSERT INTO reflex.runs (tenant_id, incident_id, playbook_version_id, trigger_alert_id,"
    " state, srcip, srcip_key, agent_id, action, action_digest, created_at, updated_at)"
    " VALUES (%s, %s, %s, %s, 'proposed', %s::inet, %s, %s, %s::jsonb, %s, %s, %s)"
    " RETURNING id"
)
_INSERT_APPROVAL_SQL: Final = (
    "INSERT INTO reflex.approvals (tenant_id, run_id, tier, created_at, deadline)"
    " VALUES (%s, %s, %s, %s, %s) RETURNING id"
)
_INSERT_CARD_SQL: Final = (
    "INSERT INTO reflex.telegram_messages (tenant_id, kind, run_id, approval_id, chat_id,"
    " desired_text, desired_buttons, priority) VALUES (%s, 'card', %s, %s, %s, %s, %s::jsonb, 1)"
)


def _skipped(ctx: ProposalContext, reason: str) -> ProposalOutcome:
    return ProposalOutcome(
        event=Event(
            event_type=EV_PROPOSAL_SKIPPED, tenant_id=ctx.tenant_id, actor_type="machine",
            actor_id=ctx.actor_id,
            subject={"incident_id": ctx.incident_id, "alert_id": ctx.alert_id},
            payload={"reason": reason, "srcip": ctx.srcip.text or "",
                     "agent_id": ctx.alert.agent.id, "rule_id": ctx.alert.rule.id},
        ),
        run_id=None,
    )


async def _create(conn: psycopg.AsyncConnection, ctx: ProposalContext, settings: Settings,
                  playbook: Playbook, address: IPAddress) -> ProposalOutcome:
    now = await db_now_async(conn, ctx.test_mode)
    deadline = now + dt.timedelta(seconds=playbook.manifest.approval_timeout_s)
    snapshot = action_mod.build(address, ctx.alert.agent.id, ctx.alert.agent.name,
                                playbook.block_duration_s, playbook.playbook_version_id)
    digest = action_mod.digest(snapshot)
    cur = await conn.execute(_INSERT_RUN_SQL, (
        ctx.tenant_id, ctx.incident_id, playbook.playbook_version_id, ctx.alert_id,
        snapshot["srcip"], srcip_key(address), snapshot["agent_id"], json.dumps(snapshot),
        digest, now, now))
    run_id: uuid.UUID = (await cur.fetchone())[0]
    cur = await conn.execute(_INSERT_APPROVAL_SQL, (
        ctx.tenant_id, run_id, playbook.manifest.approval_tier, now, deadline))
    approval_id: uuid.UUID = (await cur.fetchone())[0]
    text, buttons = await cards.render_async(conn, run_id, test_mode=ctx.test_mode)
    await conn.execute(_INSERT_CARD_SQL, (ctx.tenant_id, run_id, approval_id,
                                          settings.approval_chat_id, text, json.dumps(buttons)))
    return ProposalOutcome(
        event=Event(
            event_type=EV_PROPOSAL_CREATED, tenant_id=ctx.tenant_id, actor_type="machine",
            actor_id=ctx.actor_id,
            subject={"incident_id": ctx.incident_id, "run_id": run_id,
                     "approval_id": approval_id, "alert_id": ctx.alert_id},
            payload={"playbook_version_id": playbook.playbook_version_id,
                     "action_digest": digest.hex(), "srcip": snapshot["srcip"],
                     "agent_id": snapshot["agent_id"],
                     "block_duration_s": snapshot["block_duration_s"],
                     "deadline": format_timestamp(deadline)},
        ),
        run_id=run_id,
    )


async def run_t1_async(conn: psycopg.AsyncConnection, ctx: ProposalContext) -> ProposalOutcome:
    """T1 (4.2) inside the intake transaction; see the module docstring."""
    settings = ctx.settings
    if settings is None:
        raise RuntimeError("T1 needs the process settings (test-agent pin, approval chat)")
    if ctx.srcip.address is None:
        raise ValueError("T1 needs an alert with a valid srcip")
    await class_xact_lock_async(conn, LOCK_CLASS_PROPOSAL, str(ctx.tenant_id))
    playbook = await load_playbook_async(conn, ctx.tenant_id)
    if playbook is None:
        raise RuntimeError(f"tenant {ctx.tenant_id} has no {P1_KEY} row")
    address = canonical(ctx.srcip.address)
    target = Target(rule_id=ctx.alert.rule.id, address=address, agent_id=ctx.alert.agent.id,
                    agent_name=ctx.alert.agent.name)
    switches = await load_switches_async(conn)
    reason = await check_async(conn, ctx.tenant_id, target, playbook, switches, settings,
                               test_mode=ctx.test_mode)
    if reason == SKIP_RATE_LIMITED:
        now = await db_now_async(conn, ctx.test_mode)
        await record_rate_limited_async(conn, ctx.tenant_id, settings.approval_chat_id, now)
    if reason is not None:
        return _skipped(ctx, reason)
    try:
        async with savepoint_async(conn):
            return await _create(conn, ctx, settings, playbook, address)
    except errors.UniqueViolation as exc:
        if getattr(exc.diag, "constraint_name", None) != "runs_inflight_uq":
            raise
        return _skipped(ctx, SKIP_ALREADY_IN_FLIGHT)
