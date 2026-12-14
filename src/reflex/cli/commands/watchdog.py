"""``reflex watchdog sync`` (erratum E-04, WP-29).

Run by the host watchdog every minute as ``docker compose … exec -T
reflex-worker reflex watchdog sync --after-seq <n>``, with its spool on stdin
(one JSON object per line). It appends the not-yet-present events to the
ledger idempotently (:func:`reflex.watchdog.sync.flush`) and prints one JSON
document on stdout::

    {"appended": [...], "present": [...], "rejected": [{"event_id", "error"}],
     "requests": [{"seq", "occurred_at", "actor_id", "alert_ref", "action", "event_id"}],
     "head_seq": <int>}

``requests`` are the accepted watchdog button presses with ``seq`` above
``--after-seq`` (``-1``: none, only the head). Exit 0; 65 when stdin is not
JSON lines; 1 when the database is unreachable (the host keeps its spool).
This command writes no ``config_changed``: the watchdog events are the record.
"""

from __future__ import annotations

import argparse
import json

from reflex.cli.main import EX_OK, Cli, bad_input
from reflex.watchdog.sync import MAX_EVENTS, sync

MAX_STDIN_BYTES = 4 * 1024 * 1024


def _after_seq(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("--after-seq must be an integer >= -1") from None
    if value < -1:
        raise argparse.ArgumentTypeError("--after-seq must be an integer >= -1")
    return value


def cmd_sync(cli: Cli, args: argparse.Namespace) -> int:
    raw = cli.stdin.read(MAX_STDIN_BYTES + 1)
    if len(raw) > MAX_STDIN_BYTES:
        bad_input("stdin_too_large", f"at most {MAX_STDIN_BYTES} bytes per call")
    records = []
    for number, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except ValueError:
            bad_input("invalid_json", f"stdin line {number} is not JSON")
        if len(records) > MAX_EVENTS:
            break
    report = sync(cli.conn(), records, args.after_seq)
    cli.emit(report.to_json(), indent=None)
    return EX_OK


def register(sub: argparse._SubParsersAction) -> None:
    watchdog = sub.add_parser("watchdog", help="uptime watchdog spool and button presses (E-04)")
    wsub = watchdog.add_subparsers(dest="action_group", required=True, metavar="<action>")
    p = wsub.add_parser("sync", help="flush the host spool (stdin) and list presses")
    p.add_argument("--after-seq", type=_after_seq, required=True)
    p.set_defaults(handler=cmd_sync, command="watchdog sync")
