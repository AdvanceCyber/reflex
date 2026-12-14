"""``reflex reconcile`` and ``reflex reconcile-actions`` (spec 12.6, 12.8)
[REQ-OPS-008, REQ-CISO-006].

Both are read-only: they write nothing to the database or the ledger.

- ``reconcile --ids FILE --n8n-delivered FILE --from ISO --to ISO`` prints the
  :func:`reflex.services.reconcile.reconcile` object; exit 0 only when ``ok``.
- ``reconcile-actions --dir DIR`` prints the
  :func:`reflex.services.reconcile_actions.reconcile_actions` object; exit 0 only
  when ``ok``, exit 1 naming each case otherwise.

A missing or malformed input file exits 65 (bad input data).
"""

from __future__ import annotations

import argparse
from pathlib import Path

from reflex.cli.main import EX_OK, EX_REFUSED, Cli, bad_input
from reflex.services import reconcile as reconcile_service
from reflex.services import reconcile_actions as actions_service

EX_CASES = EX_REFUSED


def _instant(text: str):
    try:
        return reconcile_service.parse_instant(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an ISO 8601 instant with offset: {text}") from None


def cmd_reconcile(cli: Cli, args: argparse.Namespace) -> int:
    try:
        result = reconcile_service.reconcile(
            cli.conn(), ids_file=Path(args.ids), n8n_file=Path(args.n8n_delivered),
            start=args.from_, end=args.to, bindings=cli.settings.intake_key_bindings)
    except reconcile_service.ReconcileInputError as exc:
        bad_input("invalid_export", str(exc))
    cli.emit(result)
    return EX_OK if result["ok"] else EX_CASES


def cmd_reconcile_actions(cli: Cli, args: argparse.Namespace) -> int:
    try:
        result = actions_service.reconcile_actions(cli.conn(), Path(args.dir),
                                                   cli.settings.test_agent_id)
    except reconcile_service.ReconcileInputError as exc:
        bad_input("invalid_input", str(exc))
    cli.emit(result)
    return EX_OK if result["ok"] else EX_CASES


def register(sub: argparse._SubParsersAction) -> None:
    rec = sub.add_parser("reconcile", help="manager export vs Reflex and Telegram (section 12.6)")
    rec.add_argument("--ids", required=True, metavar="FILE", help="export-alerts.py output")
    rec.add_argument("--n8n-delivered", required=True, metavar="FILE",
                     help="export-n8n-delivered.py output")
    rec.add_argument("--from", dest="from_", required=True, metavar="ISO", type=_instant)
    rec.add_argument("--to", required=True, metavar="ISO", type=_instant)
    rec.set_defaults(handler=cmd_reconcile, command="reconcile")

    acts = sub.add_parser("reconcile-actions",
                          help="agent rules and AR log vs claimed nonces (section 12.6)")
    acts.add_argument("--dir", required=True, metavar="DIR")
    acts.set_defaults(handler=cmd_reconcile_actions, command="reconcile-actions")
