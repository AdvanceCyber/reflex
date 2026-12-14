"""``reflex stats --days N`` (spec 12.8) [REQ-OPS-012].

Prints the :func:`reflex.services.stats.collect` object (read-only).
"""

from __future__ import annotations

import argparse

from reflex.cli.main import EX_OK, Cli
from reflex.services import stats as stats_service


def _days(text: str) -> int:
    if not text.isascii() or not text.isdigit() \
            or not stats_service.DAYS_MIN <= int(text) <= stats_service.DAYS_MAX:
        raise argparse.ArgumentTypeError(
            f"--days must be an integer from {stats_service.DAYS_MIN} to "
            f"{stats_service.DAYS_MAX}")
    return int(text)


def cmd_stats(cli: Cli, args: argparse.Namespace) -> int:
    cli.emit(stats_service.collect(cli.conn(), days=args.days, test_mode=cli.test_mode))
    return EX_OK


def register(sub: argparse._SubParsersAction) -> None:
    stats = sub.add_parser("stats", help="value baseline figures over a window")
    stats.add_argument("--days", type=_days, required=True)
    stats.set_defaults(handler=cmd_stats, command="stats")
