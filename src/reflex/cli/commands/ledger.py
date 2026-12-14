"""``reflex ledger verify|export|show|anchor-now`` (spec 3.7, 12.3, 12.5, 12.8)
[REQ-LED-006, REQ-CISO-022, REQ-OPS-005, REQ-OPS-010].

- ``verify [--anchors FILE] [--dsn DSN]`` prints ``{ok, entries_checked,
  head_seq, first_break_seq, expected_hash, actual_hash}`` and exits 0 when
  intact, 1 at the first break, 65 on an unreadable anchors file. On the
  production database (no ``--dsn``) the result is cached in
  ``settings.last_verify`` (trigger ``cli``), and a failure takes the 12.5
  integrity path (flags, no ledger entry, one notice). With ``--dsn`` (the
  12.3 restore test) nothing is written anywhere and no Reflex configuration
  is needed; the password comes from ``PGPASSFILE``.
- ``export --run <id>`` / ``export --alert <uuid>`` print the ledger rows whose
  subject holds that run or alert as JSON lines, in ``seq`` order.
- ``show --seq <n>`` prints ``{"seq","hash","prev_hash","event_type","occurred_at"}``.
- ``anchor-now --reason <s>`` (12.8 as amended by erratum E-01, QA G-07) takes the
  transaction lock ``LOCK_ANCHOR`` (waits at most 30 s, else exit 1 ``anchor_busy``);
  it never touches ``LOCK_SCHEDULER``, which the active worker holds. It then
  runs the 03:05 anchor job of 6.8 and 12.7 in one transaction (``ledger_head_anchored`` with actor
  ``cli:ledger anchor-now``, the Telegram anchor row, ``settings.last_anchor``)
  and, after commit, the ``anchor.log`` line; prints ``{"anchored_seq",
  "anchored_hash"}``. When nothing but the previous anchor was appended since
  it, nothing is written and the output carries ``"already_anchored": true``.
  It never writes ``settings.daily_jobs``. The reason goes to the log line
  ``anchor_now reason=<s>``, not the ledger.
"""

from __future__ import annotations

import argparse
import logging
import time
import uuid
from typing import Any

import psycopg

from reflex import logs
from reflex.cli.main import (
    EX_OK,
    Cli,
    actor,
    bad_input,
    check_reason,
    refuse,
)
from reflex.config import load_runtime_paths
from reflex.constants import ANCHOR_NOW_LOCK_WAIT_S, LOCK_ANCHOR, TENANT_ZERO_ID
from reflex.ledger.anchor import AnchorFileError, load_anchors
from reflex.ledger.canonical import format_timestamp
from reflex.ledger.verify import (
    VerifyResult,
    exit_code,
    record_integrity_failure,
    record_last_verify,
    verify_chain,
)
from reflex.worker.daily import anchor_sync, write_anchor_line_sync

log = logging.getLogger("reflex.cli.ledger")


def _verify_dsn(cli: Cli, dsn: str, anchors: Any) -> VerifyResult:
    try:
        conn = psycopg.connect(dsn, autocommit=True, application_name="reflex-cli-verify")
    except psycopg.Error:
        refuse("db_unreachable", "cannot connect to the database given by --dsn")
    with conn:
        return verify_chain(conn, anchors=anchors)


def cmd_verify(cli: Cli, args: argparse.Namespace) -> int:
    anchors = None
    if args.anchors is not None:
        try:
            anchors = load_anchors(args.anchors)
        except AnchorFileError as exc:
            bad_input("invalid_anchors", str(exc))
    if args.dsn is not None:
        result = _verify_dsn(cli, args.dsn, anchors)
        cli.emit(result.to_json())
        return exit_code(result)
    conn = cli.conn()
    result = verify_chain(conn, anchors=anchors)
    with conn.transaction():
        if result.ok:
            record_last_verify(conn, result, trigger="cli", updated_by=actor(args.command))
        else:
            record_integrity_failure(conn, result, trigger="cli",
                                     chat_id=cli.settings.approval_chat_id,
                                     tenant_id=TENANT_ZERO_ID)
    if not result.ok:
        logs.log_event(log, "ledger_integrity_failed", logging.ERROR,
                       first_break_seq=result.first_break_seq, trigger="cli")
    cli.emit(result.to_json())
    return exit_code(result)


def _uuid(text: str, what: str) -> str:
    try:
        return str(uuid.UUID(text))
    except ValueError:
        bad_input(f"invalid_{what}_id", f"the {what} ID must be a UUID")


def cmd_export(cli: Cli, args: argparse.Namespace) -> int:
    key, value = ("run_id", _uuid(args.run, "run")) if args.run is not None \
        else ("alert_id", _uuid(args.alert, "alert"))
    rows = cli.conn().execute(
        "SELECT seq, occurred_at, tenant_id, event_type, actor_type, actor_id, subject, payload,"
        " prev_hash, hash FROM reflex.ledger WHERE subject->>%s = %s ORDER BY seq",
        (key, value),
    ).fetchall()
    for seq, occurred, tenant, event, a_type, a_id, subject, payload, prev, digest in rows:
        cli.emit_line({"seq": seq, "occurred_at": format_timestamp(occurred),
                       "tenant_id": str(tenant), "event_type": event,
                       "actor": {"type": a_type, "id": a_id}, "subject": subject,
                       "payload": payload, "prev_hash": bytes(prev).hex(),
                       "hash": bytes(digest).hex()})
    return EX_OK


def cmd_show(cli: Cli, args: argparse.Namespace) -> int:
    row = cli.conn().execute(
        "SELECT seq, hash, prev_hash, event_type, occurred_at FROM reflex.ledger WHERE seq = %s",
        (args.seq,),
    ).fetchone()
    if row is None:
        refuse("unknown_seq", f"no ledger row at seq {args.seq}")
    seq, digest, prev, event, occurred = row
    cli.emit({"seq": seq, "hash": bytes(digest).hex(), "prev_hash": bytes(prev).hex(),
              "event_type": event, "occurred_at": format_timestamp(occurred)})
    return EX_OK


_TRY_XACT_LOCK_SQL = "SELECT pg_try_advisory_xact_lock(%s::bigint)"


def _take_anchor_lock(conn: psycopg.Connection, wait_s: float) -> bool:
    """``LOCK_ANCHOR`` inside the caller's open transaction (erratum E-01)."""
    deadline = time.monotonic() + wait_s
    while True:
        if conn.execute(_TRY_XACT_LOCK_SQL, (LOCK_ANCHOR,)).fetchone()[0]:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))


def cmd_anchor_now(cli: Cli, args: argparse.Namespace) -> int:
    reason = check_reason(args.reason)
    paths = load_runtime_paths(cli.env)
    conn = cli.conn()
    result = None
    with conn.transaction():
        if _take_anchor_lock(conn, ANCHOR_NOW_LOCK_WAIT_S):
            # anchor_sync takes LOCK_ANCHOR again (re-entrant within the session)
            # and then LOCK_LEDGER_APPEND: the same order as the 03:05 job.
            result = anchor_sync(conn, actor_type="cli", actor_id=actor(args.command),
                                 chat_id=cli.settings.approval_chat_id,
                                 tenant_id=TENANT_ZERO_ID, skip_if_anchored=True)
    if result is None:
        refuse("anchor_busy", f"LOCK_ANCHOR not free within {ANCHOR_NOW_LOCK_WAIT_S} s")
    logs.log_event(log, "anchor_now", logging.INFO, reason=reason,
                   already_anchored=str(result.already_anchored).lower())
    if not result.already_anchored:
        write_anchor_line_sync(conn, paths.anchor_log, result)
    out = {"anchored_seq": result.seq, "anchored_hash": result.hash}
    if result.already_anchored:
        out["already_anchored"] = True
    cli.emit(out)
    return EX_OK


def _seq(text: str) -> int:
    if not text.isascii() or not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError("--seq must be a positive integer")
    return int(text)


def register(sub: argparse._SubParsersAction) -> None:
    ledger = sub.add_parser("ledger", help="hash-chained ledger")
    lsub = ledger.add_subparsers(dest="action_group", required=True, metavar="<action>")

    verify = lsub.add_parser("verify", help="verify the chain (and anchors)")
    verify.add_argument("--anchors", metavar="FILE")
    verify.add_argument("--dsn", metavar="DSN", help="verify another database (restore test)")
    verify.set_defaults(handler=cmd_verify, command="ledger verify")

    export = lsub.add_parser("export", help="ledger rows of one run or alert (JSON lines)")
    which = export.add_mutually_exclusive_group(required=True)
    which.add_argument("--run", metavar="RUN_ID")
    which.add_argument("--alert", metavar="ALERT_UUID")
    export.set_defaults(handler=cmd_export, command="ledger export")

    show = lsub.add_parser("show", help="one ledger row's hash fields")
    show.add_argument("--seq", type=_seq, required=True)
    show.set_defaults(handler=cmd_show, command="ledger show")

    anchor = lsub.add_parser("anchor-now", help="on-demand anchor (section 12.7)")
    anchor.add_argument("--reason", required=True)
    anchor.set_defaults(handler=cmd_anchor_now, command="ledger anchor-now")
