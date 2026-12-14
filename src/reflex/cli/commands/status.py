"""Read-only inspection: ``reflex status``, ``notices``, ``alert show``, ``run show``
(spec 12.8, 5.8) [REQ-OPS-002, REQ-OPS-007, REQ-INTAKE-006, REQ-RB-008].

- ``status`` prints the 5.8.1 body indented (:func:`reflex.services.status.collect`,
  the same function both API services use); exit 0, or 1 when ``db`` is not ``ok``.
- ``notices --since <iso>``: each ``telegram_messages`` row of kind ``notice``
  or ``anchor`` created since ``<iso>`` with ``id``, ``kind``, ``created_at``,
  ``sent_version``, ``failed`` and the first line of ``desired_text``.
- ``alert show --wazuh-id <id>``: the tenant-zero alert with that Wazuh ``id``
  (exit 1 when absent).
- ``run show <run id>``: state, timers, dispatch attempts and the card row;
  never a rollback token (none is stored, REQ-RB-008).
"""

from __future__ import annotations

import argparse
import uuid
from typing import Any

from reflex.cli.main import EX_OK, EX_REFUSED, Cli, bad_input, refuse
from reflex.constants import TENANT_ZERO_ID
from reflex.ledger.canonical import format_timestamp
from reflex.services import status as status_service


def _ts(value: Any) -> str | None:
    return None if value is None else format_timestamp(value)


def parse_since(text: str) -> Any:
    since = status_service.parse_timestamp(text)
    if since is None:
        bad_input("invalid_since", "--since must be an ISO 8601 timestamp with a time zone, "
                                   "e.g. 2026-12-13T00:00:00Z")
    return since


def cmd_status(cli: Cli, args: argparse.Namespace) -> int:
    settings = cli.settings
    conn = cli.try_conn()
    try:
        body = status_service.collect(conn, test_mode=settings.test_mode,
                                      stale_after_s=settings.intake_stale_after_s)
    except status_service.StatusReadError as exc:
        refuse("status_read_failed", str(exc))
    cli.emit(body)
    return EX_OK if body["db"] == status_service.DB_OK else EX_REFUSED


def cmd_notices(cli: Cli, args: argparse.Namespace) -> int:
    since = parse_since(args.since)
    rows = cli.conn().execute(
        "SELECT id, kind, created_at, sent_version, failed, desired_text"
        " FROM reflex.telegram_messages WHERE kind IN ('notice', 'anchor') AND created_at >= %s"
        " ORDER BY created_at, id",
        (since,),
    ).fetchall()
    for msg_id, kind, created_at, sent_version, failed, text in rows:
        cli.emit_line({"id": str(msg_id), "kind": kind, "created_at": _ts(created_at),
                       "sent_version": sent_version, "failed": failed,
                       "text": text.splitlines()[0] if text else ""})
    return EX_OK


def cmd_alert_show(cli: Cli, args: argparse.Namespace) -> int:
    row = cli.conn().execute(
        "SELECT id, wazuh_alert_id, received_at, rule_id, rule_level, agent_id, host(srcip)"
        " FROM reflex.alerts WHERE tenant_id = %s AND wazuh_alert_id = %s"
        " ORDER BY received_at DESC LIMIT 1",
        (TENANT_ZERO_ID, args.wazuh_id),
    ).fetchone()
    if row is None:
        refuse("unknown_alert", f"no tenant-zero alert with Wazuh id {args.wazuh_id!r}")
    alert_id, wazuh_id, received_at, rule_id, level, agent_id, srcip = row
    cli.emit({"id": str(alert_id), "wazuh_alert_id": wazuh_id, "received_at": _ts(received_at),
              "rule_id": rule_id, "rule_level": level, "agent_id": agent_id, "srcip": srcip})
    return EX_OK


def cmd_run_show(cli: Cli, args: argparse.Namespace) -> int:
    try:
        run_id = str(uuid.UUID(args.run_id))
    except ValueError:
        bad_input("invalid_run_id", "the run ID must be a UUID")
    conn = cli.conn()
    row = conn.execute(
        "SELECT r.state, r.state_reason, a.decided_at, r.dispatched_at, r.block_expires_at"
        " FROM reflex.runs r LEFT JOIN reflex.approvals a ON a.run_id = r.id WHERE r.id = %s",
        (run_id,),
    ).fetchone()
    if row is None:
        refuse("unknown_run", f"no run {run_id}")
    state, reason, decided_at, dispatched_at, block_expires_at = row
    attempts = conn.execute(
        "SELECT n.purpose, n.rollback_cycle, d.attempt, d.started_at, d.finished_at,"
        " d.http_status, d.outcome FROM reflex.dispatch_attempts d"
        " JOIN reflex.nonces n ON n.id = d.nonce_id WHERE n.run_id = %s"
        " ORDER BY d.started_at, d.attempt",
        (run_id,),
    ).fetchall()
    card = conn.execute(
        "SELECT kind, sent_version, desired_buttons FROM reflex.telegram_messages"
        " WHERE run_id = %s AND kind = 'card'",
        (run_id,),
    ).fetchone()
    card_out = None
    if card is not None:
        buttons = card[2] if isinstance(card[2], list) else []
        card_out = {"kind": card[0], "sent_version": card[1],
                    "actions": [b.get("action") for b in buttons if isinstance(b, dict)]}
    cli.emit({
        "run_id": run_id,
        "state": state,
        "state_reason": reason,
        "decided_at": _ts(decided_at),
        "dispatched_at": _ts(dispatched_at),
        "block_expires_at": _ts(block_expires_at),
        "dispatch_attempts": [
            {"purpose": p, "rollback_cycle": c, "attempt": n, "started_at": _ts(s),
             "finished_at": _ts(f), "http_status": h, "outcome": o}
            for p, c, n, s, f, h, o in attempts
        ],
        "card": card_out,
    })
    return EX_OK


def register(sub: argparse._SubParsersAction) -> None:
    status = sub.add_parser("status", help="the 5.8 status JSON")
    status.set_defaults(handler=cmd_status, command="status")

    notices = sub.add_parser("notices", help="notice and anchor messages since a time")
    notices.add_argument("--since", required=True, metavar="ISO")
    notices.set_defaults(handler=cmd_notices, command="notices")

    alert = sub.add_parser("alert", help="stored alerts")
    alsub = alert.add_subparsers(dest="action_group", required=True, metavar="<action>")
    show = alsub.add_parser("show", help="one tenant-zero alert by Wazuh id")
    show.add_argument("--wazuh-id", required=True)
    show.set_defaults(handler=cmd_alert_show, command="alert show")

    run = sub.add_parser("run", help="runs")
    rsub = run.add_subparsers(dest="action_group", required=True, metavar="<action>")
    rshow = rsub.add_parser("show", help="one run's state, attempts and card")
    rshow.add_argument("run_id")
    rshow.set_defaults(handler=cmd_run_show, command="run show")
