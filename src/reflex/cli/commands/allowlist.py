"""``reflex allowlist add|remove|list|sync-critical`` (spec 12.8, 10.2, 3.2)
[REQ-OPS-007, REQ-PB-005, REQ-CISO-009].

All commands act on tenant zero. ``add`` takes a single address or a CIDR
without host bits (stored as ``cidr``); category ``critical_infra`` needs both
``--source`` and ``--fetched-on`` (exit 65 otherwise). ``remove`` deletes one
(cidr, category) row. ``list`` is read-only (one JSON line per entry).
``sync-critical`` replaces every ``critical_infra`` row of tenant zero with
the image's ``seeds/critical-infra.json`` in one transaction and ledgers
``config_changed {setting "allowlist.critical_infra", old "<n> entries sha256
<hex>", new "<m> entries sha256 <hex>", note}``; an unchanged list writes
nothing.
"""

from __future__ import annotations

import argparse
from typing import Any

import psycopg

from reflex.cli.main import (
    EX_OK,
    Cli,
    actor,
    bad_input,
    config_changed,
    jcs,
    refuse,
)
from reflex.constants import TENANT_ZERO_ID
from reflex.services import allowlist as svc
from reflex.services.allowlist import AllowlistInputError

SYNC_SETTING = "allowlist.critical_infra"


def _today(conn: psycopg.Connection) -> Any:
    return conn.execute("SELECT current_date").fetchone()[0]


def _entry_json(row: tuple) -> dict[str, Any]:
    cidr, category, note, source, fetched_on, created_by, created_at = row
    return {"cidr": cidr, "category": category, "note": note, "source": source,
            "fetched_on": None if fetched_on is None else fetched_on.isoformat(),
            "created_by": created_by, "created_at": created_at.isoformat()}


def cmd_add(cli: Cli, args: argparse.Namespace) -> int:
    try:
        cidr = svc.normalise_cidr(args.cidr)
        note = svc.check_note(args.note)
        source = None if args.source is None else svc.check_source(args.source)
    except AllowlistInputError as exc:
        bad_input("invalid_allowlist_entry", str(exc))
    if args.category == svc.CRITICAL and (args.source is None or args.fetched_on is None):
        bad_input("source_required",
                  "category critical_infra requires --source and --fetched-on (REQ-CISO-009)")
    conn = cli.conn()
    fetched_on = None
    if args.fetched_on is not None:
        try:
            fetched_on = svc.check_fetched_on(args.fetched_on, _today(conn))
        except AllowlistInputError as exc:
            bad_input("invalid_allowlist_entry", str(exc))
    with conn.transaction():
        row = conn.execute(
            "INSERT INTO reflex.allowlist_entries"
            " (tenant_id, cidr, category, note, source, fetched_on, created_by)"
            " VALUES (%s, %s::cidr, %s, %s, %s, %s, %s)"
            " ON CONFLICT (tenant_id, cidr, category) DO NOTHING RETURNING id",
            (TENANT_ZERO_ID, cidr, args.category, note, source, fetched_on,
             actor(args.command)),
        ).fetchone()
        if row is None:
            refuse("allowlist_exists", f"{cidr} is already listed as {args.category}")
        new = {"category": args.category, "note": note, "source": source,
               "fetched_on": None if fetched_on is None else fetched_on.isoformat()}
        seq = config_changed(conn, args.command, f"allowlist.{cidr}", jcs(None), jcs(new), note)
    cli.emit({"id": str(row[0]), "cidr": cidr, "category": args.category, "ledger_seq": seq})
    return EX_OK


def cmd_remove(cli: Cli, args: argparse.Namespace) -> int:
    try:
        cidr = svc.normalise_cidr(args.cidr)
    except AllowlistInputError as exc:
        bad_input("invalid_allowlist_entry", str(exc))
    conn = cli.conn()
    with conn.transaction():
        row = conn.execute(
            "DELETE FROM reflex.allowlist_entries"
            " WHERE tenant_id = %s AND cidr = %s::cidr AND category = %s"
            " RETURNING note, source, fetched_on",
            (TENANT_ZERO_ID, cidr, args.category),
        ).fetchone()
        if row is None:
            refuse("allowlist_not_found", f"{cidr} is not listed as {args.category}")
        note, source, fetched_on = row
        old = {"category": args.category, "note": note, "source": source,
               "fetched_on": None if fetched_on is None else fetched_on.isoformat()}
        seq = config_changed(conn, args.command, f"allowlist.{cidr}", jcs(old), jcs(None),
                             "allowlist entry removed")
    cli.emit({"cidr": cidr, "category": args.category, "removed": True, "ledger_seq": seq})
    return EX_OK


def cmd_list(cli: Cli, args: argparse.Namespace) -> int:
    conn = cli.conn()
    query = ("SELECT cidr::text, category, note, source, fetched_on, created_by, created_at"
             " FROM reflex.allowlist_entries WHERE tenant_id = %s")
    params: list[Any] = [TENANT_ZERO_ID]
    if args.category is not None:
        query += " AND category = %s"
        params.append(args.category)
    query += " ORDER BY category, cidr"
    for row in conn.execute(query, params).fetchall():
        cli.emit_line(_entry_json(row))
    return EX_OK


def cmd_sync_critical(cli: Cli, args: argparse.Namespace) -> int:
    conn = cli.conn()
    path = svc.seeds_path(svc.CRITICAL_FILE, cli.env)
    try:
        entries = svc.load_critical(path, today=_today(conn))
    except AllowlistInputError as exc:
        bad_input("invalid_critical_infra", str(exc))
    new_rows = [e.as_json() for e in entries]
    with conn.transaction():
        current = conn.execute(
            "SELECT cidr::text, note, source, fetched_on FROM reflex.allowlist_entries"
            " WHERE tenant_id = %s AND category = %s FOR UPDATE",
            (TENANT_ZERO_ID, svc.CRITICAL),
        ).fetchall()
        old_rows = [{"cidr": c, "note": n, "source": s, "fetched_on": f.isoformat()}
                    for c, n, s, f in current]
        old_text, new_text = svc.summary(old_rows), svc.summary(new_rows)
        if old_text == new_text:
            cli.emit({"changed": False, "entries": len(new_rows), "summary": new_text})
            return EX_OK
        conn.execute("DELETE FROM reflex.allowlist_entries WHERE tenant_id = %s"
                     " AND category = %s", (TENANT_ZERO_ID, svc.CRITICAL))
        for e in entries:
            conn.execute(
                "INSERT INTO reflex.allowlist_entries"
                " (tenant_id, cidr, category, note, source, fetched_on, created_by)"
                " VALUES (%s, %s::cidr, %s, %s, %s, %s, %s)",
                (TENANT_ZERO_ID, e.cidr, svc.CRITICAL, e.note, e.source, e.fetched_on,
                 actor(args.command)),
            )
        seq = config_changed(conn, args.command, SYNC_SETTING, old_text, new_text,
                             f"synced from {path.name}")
    cli.emit({"changed": True, "old": old_text, "new": new_text, "ledger_seq": seq})
    return EX_OK


def register(sub: argparse._SubParsersAction) -> None:
    allow = sub.add_parser("allowlist", help="tenant zero allowlist")
    asub = allow.add_subparsers(dest="action_group", required=True, metavar="<action>")

    add = asub.add_parser("add", help="add an address or CIDR")
    add.add_argument("cidr")
    add.add_argument("--category", required=True, choices=svc.CATEGORIES)
    add.add_argument("--note", required=True)
    add.add_argument("--source")
    add.add_argument("--fetched-on", metavar="YYYY-MM-DD")
    add.set_defaults(handler=cmd_add, command="allowlist add")

    remove = asub.add_parser("remove", help="remove one entry")
    remove.add_argument("cidr")
    remove.add_argument("--category", required=True, choices=svc.CATEGORIES)
    remove.set_defaults(handler=cmd_remove, command="allowlist remove")

    lst = asub.add_parser("list", help="list entries (read-only)")
    lst.add_argument("--category", choices=svc.CATEGORIES)
    lst.set_defaults(handler=cmd_list, command="allowlist list")

    sync = asub.add_parser("sync-critical", help="replace critical_infra from the seed file")
    sync.set_defaults(handler=cmd_sync_critical, command="allowlist sync-critical")
