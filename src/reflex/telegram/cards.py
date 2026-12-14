"""Approval card text and buttons (spec 6.6, 6.4, 6.9) [REQ-TG-009, REQ-TG-010, REQ-CISO-003,
REQ-CISO-010, REQ-CISO-011, REQ-CISO-032, REQ-PB-008].

:func:`render` builds the plain-text card from :class:`CardFacts`, which
:func:`load_facts_async` reads from Reflex's own tables at render time:

- the action line (first, and repeated last directly above the buttons) uses
  only the run's action snapshot (REQ-CISO-003, REQ-CISO-011);
- every alert-derived string (``rule.description``, the snapshot
  ``agent_name``, the approver ``display_name``, the GreyNoise ``name``) goes
  through :func:`reflex.domain.text.untrusted`;
- "First seen by Reflex" and the "Single recent alert" warning (REQ-CISO-010),
  the 7-day history (REQ-PB-008) and "Other pending approvals" (REQ-CISO-032)
  are computed from the database at each render, never from an outside call;
- the text is at most 3,500 characters: the History, Enrichment and First seen
  lines are dropped in that order, then the alert text is cut further; the two
  ACTION lines are never removed.

The history line reads ``History: <n> alerts, <m> prior block(s) in 7 days``:
the PRD acceptance text of REQ-PB-008 ("3 alerts, 1 prior block in 7 days")
wins over the spec's template wording.

The text carries no ``full_log`` and no raw JSON (REQ-TG-009). Messages are
sent without any parse mode (6.6).
"""

from __future__ import annotations

import base64
import datetime as dt
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from psycopg import sql
from psycopg.rows import dict_row

from reflex.constants import (
    APPROVAL_PENDING,
    REVALIDATION_PREFIX,
    ROLLBACK_MAX_ATTEMPTS,
    RUN_ACTIVE,
    RUN_APPROVED,
    RUN_CALLBACK_TIMEOUT,
    RUN_DENIED,
    RUN_DISPATCH_BLOCKED,
    RUN_DISPATCH_FAILED,
    RUN_DISPATCHED,
    RUN_EXPIRED,
    RUN_FAILED,
    RUN_PROPOSED,
    RUN_ROLLBACK_DISPATCHED,
    RUN_ROLLBACK_FAILED,
    RUN_ROLLBACK_PENDING,
    RUN_ROLLED_BACK,
)
from reflex.domain.text import format_duration, format_utc, untrusted
from reflex.services.clock import now_sql

MAX_CARD_CHARS: Final = 3500
AGENT_NAME_LIMIT: Final = 64
DESCRIPTION_LIMIT: Final = 160
GREYNOISE_NAME_LIMIT: Final = 40
FRESH_ALERT_S: Final = 600  # REQ-CISO-010: first alert under 10 minutes old
HISTORY_DAYS: Final = 7

WARNING_LINE: Final = "Single recent alert: confirm this is not your own address"
ALLOWLIST_LINE: Final = "Allowlist: not on the built-in, tenant or critical_infra allowlist"
LABEL_APPROVE: Final = "Approve"
LABEL_DENY: Final = "Deny"
LABEL_ROLLBACK: Final = "Roll back"

_STATUS_LINE_RE: Final = re.compile(r"^Status: .*$", re.MULTILINE)
_DEADLINE_LINE_RE: Final = re.compile(r"^Deadline: .*(\n|$)", re.MULTILINE)
_ENRICHMENT_LINE_RE: Final = re.compile(r"^Enrichment: .*$", re.MULTILINE)


# --------------------------------------------------------------------------
# Buttons (6.4 grammar, 6.6 table)
# --------------------------------------------------------------------------
def button_ref(run_id: uuid.UUID | str) -> str:
    """``base64url(run_id.bytes)`` without padding: 22 characters (6.4)."""
    raw = uuid.UUID(str(run_id)).bytes
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def buttons_for(state: str, run_id: uuid.UUID | str, affected_agents: Sequence[str] = ()
                ) -> list[dict[str, str]]:
    """``desired_buttons`` for a run state (6.6): one row, ACTION line directly above."""
    ref = button_ref(run_id)
    if state == RUN_PROPOSED:
        return [{"label": LABEL_APPROVE, "action": "a", "ref": ref},
                {"label": LABEL_DENY, "action": "d", "ref": ref}]
    if state in (RUN_ACTIVE, RUN_CALLBACK_TIMEOUT, RUN_ROLLBACK_FAILED) \
            or (state == RUN_FAILED and len(affected_agents) > 0):
        return [{"label": LABEL_ROLLBACK, "action": "r", "ref": ref}]
    return []


# --------------------------------------------------------------------------
# Facts and rendering
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class CardFacts:
    """Everything one card render needs, read from Reflex's own tables."""

    run_id: str
    state: str
    action: Mapping[str, Any]
    rule_id: str
    rule_level: int
    rule_description: str
    alert_count: int
    now: dt.datetime
    first_seen: dt.datetime | None
    history_alerts: int
    history_blocks: int
    other_pending: int
    approval_status: str | None = None
    deadline: dt.datetime | None = None
    decided_at: dt.datetime | None = None
    decided_reason: str | None = None
    approver_name: str | None = None
    state_reason: str | None = None
    dispatched_at: dt.datetime | None = None
    block_expires_at: dt.datetime | None = None
    affected_agents: tuple[str, ...] = ()
    wazuh_http_status: int | None = None
    rollback_cycle: int = 1
    rollback_attempts: int = 0
    enrichment: Mapping[str, Any] | None = field(default=None)
    updated_at: dt.datetime | None = None


def enrichment_line(enrichment: Mapping[str, Any] | None) -> str:
    """``Enrichment: AbuseIPDB <s>/100 (<r> reports); GreyNoise <c>, <name>`` or ``none`` (6.9)."""
    parts: list[str] = []
    data = enrichment if isinstance(enrichment, Mapping) else {}
    abuse = data.get("abuseipdb")
    if isinstance(abuse, Mapping) and isinstance(abuse.get("score"), int) \
            and isinstance(abuse.get("reports"), int):
        parts.append(f"AbuseIPDB {abuse['score']}/100 ({abuse['reports']} reports)")
    grey = data.get("greynoise")
    if isinstance(grey, Mapping) and isinstance(grey.get("classification"), str):
        text = f"GreyNoise {untrusted(grey['classification'], GREYNOISE_NAME_LIMIT)}"
        if grey.get("name"):
            text += f", {untrusted(grey['name'], GREYNOISE_NAME_LIMIT)}"
        parts.append(text)
    return "Enrichment: " + ("; ".join(parts) if parts else "none")


def _time(value: dt.datetime | None) -> str:
    return format_utc(value) if value is not None else "unknown"


def _approver(name: str | None) -> str:
    return untrusted(name, AGENT_NAME_LIMIT) if name else "an approver"


def approved_status(approver_name: str | None, decided_at: dt.datetime | None) -> str:
    """6.6 status line of T2: ``APPROVED by <display_name> at <time>. Dispatching.``"""
    return f"APPROVED by {_approver(approver_name)} at {_time(decided_at)}. Dispatching."


def denied_status(approver_name: str | None, decided_at: dt.datetime | None) -> str:
    """6.6 status line of T3 [REQ-APR-005]: ``Denied by <display_name> at <time>. ...``"""
    return f"Denied by {_approver(approver_name)} at {_time(decided_at)}. No action taken."


def dispatch_blocked_status(reason: str | None) -> str:
    """6.6 status line of T6: ``Not dispatched (<stale approval or kill switch on>). ...``"""
    why = "stale approval" if reason == "stale_approval" else "kill switch on"
    return f"Not dispatched ({why}). No action taken."


def dispatched_status(dispatched_at: dt.datetime | None) -> str:
    """6.6 status line of T5: ``Dispatched at <time>. Waiting for the engine.``"""
    return f"Dispatched at {_time(dispatched_at)}. Waiting for the engine."


def dispatch_failed_status(reason: str | None) -> str:
    """6.6 status line of T10: ``Dispatch failed (<reason>). The engine did not claim it, ...``"""
    return (f"Dispatch failed ({untrusted(reason or 'unknown', 64)}). The engine did not claim"
            " it, so no action was taken.")


def status_line(f: CardFacts) -> str:
    """The 6.6 status line for the run's state (without the ``Status: `` prefix)."""
    state = f.state
    if state == RUN_PROPOSED:
        return "pending approval"
    if state == RUN_APPROVED:
        return approved_status(f.approver_name, f.decided_at)
    if state == RUN_DENIED:
        reason = f.decided_reason or f.state_reason or ""
        if reason.startswith(REVALIDATION_PREFIX):
            return (f"Denied: proposal no longer valid ({reason[len(REVALIDATION_PREFIX):]})."
                    " No action taken.")
        return denied_status(f.approver_name, f.decided_at)
    if state == RUN_EXPIRED:
        return "Expired: no action taken."
    if state == RUN_DISPATCH_BLOCKED:
        return dispatch_blocked_status(f.state_reason)
    if state == RUN_DISPATCHED:
        return dispatched_status(f.dispatched_at)
    if state == RUN_DISPATCH_FAILED:
        return dispatch_failed_status(f.state_reason)
    if state == RUN_ACTIVE:
        return f"ACTIVE until {_time(f.block_expires_at)}."
    if state == RUN_FAILED:
        agents = ", ".join(f.affected_agents) if f.affected_agents else "none"
        status = f.wazuh_http_status if f.wazuh_http_status is not None else "unknown"
        return f"Engine reported failure (Wazuh HTTP {status}). Affected agents: {agents}."
    if state == RUN_CALLBACK_TIMEOUT:
        return (f"Outcome unknown: verify on agent. Auto-unblock at "
                f"{_time(f.block_expires_at)}.")
    if state in (RUN_ROLLBACK_PENDING, RUN_ROLLBACK_DISPATCHED):
        # rollback_dispatched: the attempt in flight; rollback_pending: the attempt about to
        # go out (rollback_attempts counts the dispatched ones, 0 right after T12/T13).
        attempt = f.rollback_attempts + (1 if state == RUN_ROLLBACK_PENDING else 0)
        attempt = min(max(attempt, 1), ROLLBACK_MAX_ATTEMPTS)
        text = f"Rolling back (attempt {attempt} of {ROLLBACK_MAX_ATTEMPTS})."
        if f.rollback_cycle > 1:
            text += f" Manual retry {f.rollback_cycle - 1}."
        return text
    if state == RUN_ROLLED_BACK:
        return f"Rolled back at {_time(f.updated_at)}."
    if state == RUN_ROLLBACK_FAILED:
        return (f"ROLLBACK FAILED after {ROLLBACK_MAX_ATTEMPTS} attempts. The block may still be"
                f" in place on {f.action.get('agent_id', '')}. Check the agent.")
    raise ValueError(f"unknown run state {state!r}")


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def _action_core(f: CardFacts) -> str:
    a = f.action
    agent = untrusted(a.get("agent_name", ""), AGENT_NAME_LIMIT)
    duration = format_duration(int(a.get("block_duration_s", 0)))
    return f"block {a.get('srcip', '')} on {agent} ({a.get('agent_id', '')}) for {duration}"


def _unblock_text(f: CardFacts) -> str:
    if f.dispatched_at is not None and f.block_expires_at is not None:
        return format_utc(f.block_expires_at)
    return f"dispatch + {format_duration(int(f.action.get('block_duration_s', 0)))}"


def single_recent_alert(f: CardFacts) -> bool:
    """REQ-CISO-010: the first alert for the srcip is under 10 minutes old and the incident
    holds one alert."""
    if f.first_seen is None or f.alert_count != 1:
        return False
    return (f.now - f.first_seen).total_seconds() < FRESH_ALERT_S


def render(f: CardFacts) -> str:
    """The card text of 6.6 (at most 3,500 characters)."""
    core = _action_core(f)
    first = f"Reflex | ACTION: {core}, auto-unblock at {_unblock_text(f)}"
    last = f"ACTION: {core}"
    agent = untrusted(f.action.get("agent_name", ""), AGENT_NAME_LIMIT)
    first_seen = "unknown" if f.first_seen is None \
        else f"{format_duration((f.now - f.first_seen).total_seconds())} ago"
    lines: list[tuple[str, str]] = [
        ("first", first),
        ("status", f"Status: {status_line(f)}"),
        ("rule", f"Rule {f.rule_id} (level {f.rule_level}), agent {agent} "
                 f"({f.action.get('agent_id', '')})"),
        ("source", f"Source IP: {f.action.get('srcip', '')}, alerts in incident: "
                   f"{f.alert_count}"),
        ("first_seen", f"First seen by Reflex: {first_seen}"),
    ]
    if single_recent_alert(f):
        lines.append(("warning", WARNING_LINE))
    lines += [
        ("history", f"History: {_plural(f.history_alerts, 'alert')}, "
                    f"{_plural(f.history_blocks, 'prior block')} in {HISTORY_DAYS} days"),
        ("allowlist", ALLOWLIST_LINE),
        ("enrichment", enrichment_line(f.enrichment)),
        ("pending", f"Other pending approvals: {f.other_pending}"),
    ]
    if f.approval_status == APPROVAL_PENDING and f.deadline is not None:
        minutes = max(0, int((f.deadline - f.now).total_seconds() // 60))
        lines.append(("deadline", f"Deadline: {format_utc(f.deadline)} ({minutes} min)"))
    description = untrusted(f.rule_description, DESCRIPTION_LIMIT)
    lines += [("alert_text", f"Alert text (unverified): {description}"), ("last", last)]

    def join() -> str:
        return "\n".join(text for _, text in lines)

    for droppable in ("history", "enrichment", "first_seen"):
        if len(join()) <= MAX_CARD_CHARS:
            break
        lines = [entry for entry in lines if entry[0] != droppable]
    excess = len(join()) - MAX_CARD_CHARS
    if excess > 0:
        idx = next(i for i, (name, _) in enumerate(lines) if name == "alert_text")
        keep = max(0, len(description) - excess - 1)
        lines[idx] = ("alert_text", f"Alert text (unverified): {description[:keep]}…")
    text = join()
    if len(text) > MAX_CARD_CHARS:  # only reachable with absurd snapshot values
        text = text[:MAX_CARD_CHARS]
    return text


# --------------------------------------------------------------------------
# Edits of an existing card text (status, deadline and enrichment lines)
# --------------------------------------------------------------------------
def with_status(text: str, status: str, *, keep_deadline: bool = False) -> str:
    """The card text with ``Status: <status>``; the ``Deadline`` line dropped unless kept."""
    edited = text if keep_deadline else _DEADLINE_LINE_RE.sub("", text)
    line = f"Status: {status}"
    if _STATUS_LINE_RE.search(edited):
        edited = _STATUS_LINE_RE.sub(lambda _m: line, edited, count=1)
    return edited.rstrip("\n") or line


def with_enrichment(text: str, enrichment: Mapping[str, Any] | None) -> str:
    """The card text with its ``Enrichment:`` line replaced (6.9); unchanged if absent."""
    line = enrichment_line(enrichment)
    if not _ENRICHMENT_LINE_RE.search(text):
        return text
    edited = _ENRICHMENT_LINE_RE.sub(lambda _m: line, text, count=1)
    return edited if len(edited) <= MAX_CARD_CHARS else text


# --------------------------------------------------------------------------
# Database read
# --------------------------------------------------------------------------
_RUN_SQL: Final = (
    "SELECT r.id, r.tenant_id, r.state, r.state_reason, r.srcip, r.srcip_key, r.action,"
    " r.dispatched_at, r.block_expires_at, r.affected_agents, r.wazuh_http_status,"
    " r.rollback_cycle, r.rollback_attempts, r.enrichment, r.trigger_alert_id, r.updated_at,"
    " a.rule_id, a.rule_level, a.rule_description, i.alert_count,"
    " ap.status AS approval_status, ap.deadline, ap.decided_at, ap.decided_reason,"
    " apv.display_name AS approver_name"
    " FROM reflex.runs r JOIN reflex.alerts a ON a.id = r.trigger_alert_id"
    " JOIN reflex.incidents i ON i.id = r.incident_id"
    " LEFT JOIN reflex.approvals ap ON ap.run_id = r.id"
    " LEFT JOIN reflex.approvers apv ON apv.id = ap.decided_by_approver_id"
    " WHERE r.id = %s"
)


def _counts_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT {now},"
        " (SELECT min(received_at) FROM reflex.alerts WHERE tenant_id = %(t)s AND srcip = %(ip)s),"
        " (SELECT count(*) FROM reflex.alerts WHERE tenant_id = %(t)s AND srcip = %(ip)s"
        "   AND id <> %(alert)s AND received_at > {now} - make_interval(days => %(days)s)),"
        " (SELECT count(*) FROM reflex.runs WHERE tenant_id = %(t)s AND srcip_key = %(key)s"
        "   AND id <> %(run)s AND dispatched_at IS NOT NULL"
        "   AND created_at > {now} - make_interval(days => %(days)s)),"
        " (SELECT count(*) FROM reflex.approvals WHERE tenant_id = %(t)s"
        "   AND status = 'pending' AND run_id <> %(run)s)"
    ).format(now=now_sql(test_mode))


async def load_facts_async(conn: Any, run_id: uuid.UUID | str, *, test_mode: bool
                           ) -> CardFacts:
    """Read the facts for one run's card (any transaction state)."""
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_RUN_SQL, (str(run_id),))
        row = await cur.fetchone()
    if row is None:
        raise LookupError(f"no run {run_id}")
    cur = await conn.execute(_counts_sql(test_mode), {
        "t": row["tenant_id"], "ip": row["srcip"], "alert": row["trigger_alert_id"],
        "key": row["srcip_key"], "run": row["id"], "days": HISTORY_DAYS,
    })
    now, first_seen, hist_alerts, hist_blocks, other_pending = await cur.fetchone()
    action = row["action"] if isinstance(row["action"], Mapping) else {}
    return CardFacts(
        run_id=str(row["id"]), state=row["state"], action=action,
        rule_id=row["rule_id"], rule_level=row["rule_level"],
        rule_description=row["rule_description"], alert_count=row["alert_count"],
        now=now, first_seen=first_seen, history_alerts=hist_alerts,
        history_blocks=hist_blocks, other_pending=other_pending,
        approval_status=row["approval_status"], deadline=row["deadline"],
        decided_at=row["decided_at"], decided_reason=row["decided_reason"],
        approver_name=row["approver_name"], state_reason=row["state_reason"],
        dispatched_at=row["dispatched_at"], block_expires_at=row["block_expires_at"],
        affected_agents=tuple(row["affected_agents"] or ()),
        wazuh_http_status=row["wazuh_http_status"], rollback_cycle=row["rollback_cycle"],
        rollback_attempts=row["rollback_attempts"], enrichment=row["enrichment"],
        updated_at=row["updated_at"],
    )


async def render_async(conn: Any, run_id: uuid.UUID | str, *, test_mode: bool
                       ) -> tuple[str, list[dict[str, str]]]:
    """``(text, buttons)`` for a run's card at this moment."""
    facts = await load_facts_async(conn, run_id, test_mode=test_mode)
    return render(facts), buttons_for(facts.state, facts.run_id, facts.affected_agents)
