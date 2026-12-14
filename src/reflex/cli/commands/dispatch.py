"""``reflex dispatch enable|disable`` (spec 12.8, 12.5, 12.9, 10.3) [REQ-DSP-005,
REQ-OPS-010, REQ-CISO-007].

The act kill switch is ``settings.dispatch_enabled``; the dispatcher and the
claim endpoint re-read it on every use. ``dispatch enable`` refuses (exit 1,
nothing changed, no ``config_changed``):

1. with error ``integrity_failed`` while ``settings.integrity_failed`` is true
   (12.5: ``reflex integrity clear`` first);
2. with error ``test_agent_name_mismatch`` while ``test_agent_gate.failed`` is
   true or the 10.3 test-agent identity gate fails when the command runs
   (12.9: ``reflex test-agent gate-clear`` first).

``dispatch disable`` always succeeds. Each change writes one
``config_changed {setting "dispatch_enabled", old, new}``; a toggle to the
current value writes nothing.
"""

from __future__ import annotations

import argparse
from typing import Any

import psycopg

from reflex import config
from reflex.cli.main import (
    EX_OK,
    Cli,
    actor,
    config_changed,
    get_setting,
    jcs,
    put_setting,
    refuse,
)
from reflex.ledger.canonical import format_timestamp

SETTING = "dispatch_enabled"


def check_test_agent_gate(cli: Cli, conn: psycopg.Connection) -> None:
    """Refuse ``test_agent_name_mismatch`` while the gate is failed or fails now (12.9)."""
    gate: Any = get_setting(conn, "test_agent_gate")
    if isinstance(gate, dict) and gate.get("failed") is True:
        refuse("test_agent_name_mismatch",
               "the test-agent identity gate has failed; see reflex test-agent gate-status",
               alert_id=gate.get("alert_id"))
    found = config.test_agent_gate(conn, cli.settings)
    if found is not None:
        alert_id, received_at = found
        refuse("test_agent_name_mismatch",
               "an alert from the pinned test agent reports another name",
               alert_id=alert_id, received_at=format_timestamp(received_at))


def toggle_setting(cli: Cli, args: argparse.Namespace, setting: str, value: bool,
                   note: str) -> tuple[bool, int | None]:
    """Shared body of the boolean toggles; the caller has run its refusal checks."""
    conn = cli.conn()
    current = get_setting(conn, setting, lock=True)
    if current is value:
        return False, None
    put_setting(conn, setting, value, actor(args.command))
    seq = config_changed(conn, args.command, setting, jcs(current), jcs(value), note)
    return True, seq


def cmd_enable(cli: Cli, args: argparse.Namespace) -> int:
    conn = cli.conn()
    with conn.transaction():
        get_setting(conn, SETTING, lock=True)
        if get_setting(conn, "integrity_failed", lock=True) is True:
            refuse("integrity_failed",
                   "the ledger integrity flag is set; run reflex integrity clear first")
        check_test_agent_gate(cli, conn)
        changed, seq = toggle_setting(cli, args, SETTING, True, "act kill switch lifted")
    cli.emit({SETTING: True, "changed": changed, "ledger_seq": seq})
    return EX_OK


def cmd_disable(cli: Cli, args: argparse.Namespace) -> int:
    conn = cli.conn()
    with conn.transaction():
        changed, seq = toggle_setting(cli, args, SETTING, False, "act kill switch engaged")
    cli.emit({SETTING: False, "changed": changed, "ledger_seq": seq})
    return EX_OK


def register(sub: argparse._SubParsersAction) -> None:
    dispatch = sub.add_parser("dispatch", help="act kill switch")
    dsub = dispatch.add_subparsers(dest="action_group", required=True, metavar="<action>")
    enable = dsub.add_parser("enable", help="lift the act kill switch")
    enable.set_defaults(handler=cmd_enable, command="dispatch enable")
    disable = dsub.add_parser("disable", help="engage the act kill switch")
    disable.set_defaults(handler=cmd_disable, command="dispatch disable")
