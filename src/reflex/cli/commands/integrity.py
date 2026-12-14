"""``reflex integrity clear --reason <s> [--accept-break <seq>]`` (spec 12.5, 12.8)
[REQ-OPS-010, REQ-LED-006, REQ-DSP-005].

The reason must be 10 to 500 characters (exit 64). The command refuses with
exit 1 and changes nothing when ``integrity_failed`` is not set
(``integrity_not_failed``), or when a fresh verify of the chain still fails
and ``--accept-break`` does not name the reported ``first_break_seq``
(``ledger_verify_failed``, the verify result printed). Otherwise one
transaction records the fresh verify in ``settings.last_verify`` (trigger
``cli``), sets ``integrity_failed = false`` and ledgers ``config_changed
{setting "integrity_failed", old "true", new "false", note <reason>}``. It
never re-enables dispatch: ``reflex dispatch enable`` is the separate step.
"""

from __future__ import annotations

import argparse

from reflex.cli.main import (
    EX_OK,
    Cli,
    actor,
    check_reason,
    config_changed,
    get_setting,
    jcs,
    put_setting,
    refuse,
)
from reflex.ledger.verify import record_last_verify, verify_chain

SETTING = "integrity_failed"


def _seq(text: str) -> int:
    if not text.isascii() or not text.isdigit():
        raise argparse.ArgumentTypeError("--accept-break must be a ledger seq")
    return int(text)


def cmd_clear(cli: Cli, args: argparse.Namespace) -> int:
    reason = check_reason(args.reason)
    conn = cli.conn()
    if get_setting(conn, SETTING) is not True:
        refuse("integrity_not_failed", "settings.integrity_failed is not set")
    result = verify_chain(conn)
    if not result.ok and args.accept_break != result.first_break_seq:
        refuse("ledger_verify_failed",
               "the chain still fails; investigate, then pass --accept-break <first_break_seq>",
               verify=result.to_json())
    with conn.transaction():
        if get_setting(conn, SETTING, lock=True) is not True:
            refuse("integrity_not_failed", "settings.integrity_failed is not set")
        record_last_verify(conn, result, trigger="cli", updated_by=actor(args.command))
        put_setting(conn, SETTING, False, actor(args.command))
        seq = config_changed(conn, args.command, SETTING, jcs(True), jcs(False), reason)
    cli.emit({"integrity_failed": False, "verify": result.to_json(),
              "accepted_break": None if result.ok else result.first_break_seq,
              "ledger_seq": seq, "dispatch_enabled": get_setting(conn, "dispatch_enabled")})
    return EX_OK


def register(sub: argparse._SubParsersAction) -> None:
    integrity = sub.add_parser("integrity", help="ledger integrity flag")
    isub = integrity.add_subparsers(dest="action_group", required=True, metavar="<action>")
    clear = isub.add_parser("clear", help="clear integrity_failed after investigation")
    clear.add_argument("--reason", required=True)
    clear.add_argument("--accept-break", type=_seq, metavar="SEQ")
    clear.set_defaults(handler=cmd_clear, command="integrity clear")
