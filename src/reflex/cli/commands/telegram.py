"""``reflex telegram enable|disable`` (spec 12.8, 6.3, 6.7) [REQ-OPS-007, REQ-TG-002].

Toggles ``settings.telegram_enabled``: while false the poller stops and the
outbox pauses (6.3, 6.7), and ``reflex status`` reports ``telegram:
"disabled"``. Each change writes one ``config_changed {setting
"telegram_enabled"}``; a toggle to the current value writes nothing.
"""

from __future__ import annotations

import argparse

from reflex.cli.commands.dispatch import toggle_setting
from reflex.cli.main import EX_OK, Cli

SETTING = "telegram_enabled"


def cmd_toggle(cli: Cli, args: argparse.Namespace) -> int:
    value = args.value
    conn = cli.conn()
    with conn.transaction():
        changed, seq = toggle_setting(cli, args, SETTING, value,
                                      "Telegram enabled" if value else "Telegram disabled")
    cli.emit({SETTING: value, "changed": changed, "ledger_seq": seq})
    return EX_OK


def register(sub: argparse._SubParsersAction) -> None:
    telegram = sub.add_parser("telegram", help="Telegram poller and outbox switch")
    tsub = telegram.add_subparsers(dest="action_group", required=True, metavar="<action>")
    for action, value in (("enable", True), ("disable", False)):
        p = tsub.add_parser(action)
        p.set_defaults(handler=cmd_toggle, command=f"telegram {action}", value=value)
