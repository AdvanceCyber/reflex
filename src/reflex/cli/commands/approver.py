"""``reflex approver add|remove`` (spec 12.8, 3.2, 5.9.2) [REQ-OPS-007, REQ-CISO-014].

``approver add --tenant <slug> --display-name <s> [--telegram-user-id <n>]
[--user <username>] --attest-2sv "<note>"`` refuses without ``--attest-2sv``
(exit 1, the REQ-CISO-014 two-step-verification attestation), needs a
Telegram user ID or a linked Reflex user (or both), and sets
``attest_2sv_at = now()``. ``approver remove <id>`` sets ``active = false``
and ``deactivated_at = now()``. Either change bumps the linked user's
``roles_version`` (sessions rotate, 5.9.2) and writes one ``config_changed``
(setting ``approver.<id>``).
"""

from __future__ import annotations

import argparse
import uuid
from typing import Any, Final

import psycopg

from reflex.cli.main import (
    EX_OK,
    Cli,
    bad_input,
    config_changed,
    jcs,
    refuse,
    tenant_id_of,
)

DISPLAY_NAME_MAX: Final = 64
ATTEST_NOTE_MAX: Final = 200
TELEGRAM_ID_MAX: Final = 2**63 - 1


def _telegram_id(text: str) -> int:
    if not text.isascii() or not text.isdigit() or not 1 <= int(text) <= TELEGRAM_ID_MAX:
        raise argparse.ArgumentTypeError("telegram user ID must be a positive integer")
    return int(text)


def _check_text(value: str, name: str, limit: int) -> str:
    if not 1 <= len(value) <= limit or not value.isprintable():
        bad_input(f"invalid_{name}", f"{name} must be 1-{limit} printable characters")
    return value


def cmd_add(cli: Cli, args: argparse.Namespace) -> int:
    if args.attest_2sv is None:
        refuse("attest_2sv_required",
               "--attest-2sv \"<note>\" is required: record that the approver's Telegram and "
               "Reflex accounts use two-step verification (REQ-CISO-014)")
    note = _check_text(args.attest_2sv, "attest_2sv", ATTEST_NOTE_MAX)
    display = _check_text(args.display_name, "display_name", DISPLAY_NAME_MAX)
    if args.telegram_user_id is None and args.user is None:
        bad_input("approver_identity_required", "give --telegram-user-id, --user, or both")
    conn = cli.conn()
    with conn.transaction():
        tenant_id = tenant_id_of(conn, args.tenant)
        user_id = None
        if args.user is not None:
            row = conn.execute(
                "SELECT id FROM reflex.users WHERE username = %s AND tenant_id = %s FOR UPDATE",
                (args.user, tenant_id),
            ).fetchone()
            if row is None:
                bad_input("unknown_user", f"no user {args.user!r} in tenant {args.tenant}")
            user_id = row[0]
        try:
            with conn.transaction():
                approver_id = conn.execute(
                    "INSERT INTO reflex.approvers (tenant_id, user_id, telegram_user_id,"
                    " display_name, attest_2sv_at, attest_2sv_note)"
                    " VALUES (%s, %s, %s, %s, now(), %s) RETURNING id",
                    (tenant_id, user_id, args.telegram_user_id, display, note),
                ).fetchone()[0]
        except psycopg.errors.UniqueViolation:
            refuse("approver_exists",
                   "an active approver with this Telegram user ID or user already exists")
        if user_id is not None:
            conn.execute("UPDATE reflex.users SET roles_version = roles_version + 1,"
                         " updated_at = now() WHERE id = %s", (user_id,))
        new = {"tenant": args.tenant, "display_name": display, "active": True,
               "telegram_user_id": args.telegram_user_id, "user": args.user}
        seq = config_changed(conn, args.command, f"approver.{approver_id}", jcs(None), jcs(new),
                             note, tenant_id=tenant_id)
    cli.emit({"approver_id": str(approver_id), "tenant": args.tenant, "ledger_seq": seq})
    return EX_OK


def cmd_remove(cli: Cli, args: argparse.Namespace) -> int:
    try:
        approver_id = str(uuid.UUID(args.id))
    except ValueError:
        bad_input("invalid_approver_id", "the approver ID must be a UUID")
    conn = cli.conn()
    with conn.transaction():
        row = conn.execute(
            "SELECT a.tenant_id, a.user_id, a.active, a.display_name, a.telegram_user_id,"
            " u.username, t.slug FROM reflex.approvers a"
            " JOIN reflex.tenants t ON t.id = a.tenant_id"
            " LEFT JOIN reflex.users u ON u.id = a.user_id"
            " WHERE a.id = %s FOR UPDATE OF a",
            (approver_id,),
        ).fetchone()
        if row is None:
            refuse("unknown_approver", f"no approver {approver_id}")
        tenant_id, user_id, active, display, tg_id, username, slug = row
        if not active:
            refuse("approver_not_active", f"approver {approver_id} is already removed")
        conn.execute("UPDATE reflex.approvers SET active = false, deactivated_at = now()"
                     " WHERE id = %s", (approver_id,))
        if user_id is not None:
            conn.execute("UPDATE reflex.users SET roles_version = roles_version + 1,"
                         " updated_at = now() WHERE id = %s", (user_id,))
        base: dict[str, Any] = {"tenant": slug, "display_name": display,
                                "telegram_user_id": tg_id, "user": username}
        seq = config_changed(conn, args.command, f"approver.{approver_id}",
                             jcs({**base, "active": True}), jcs({**base, "active": False}),
                             "approver removed", tenant_id=str(tenant_id))
    cli.emit({"approver_id": approver_id, "active": False, "ledger_seq": seq})
    return EX_OK


def register(sub: argparse._SubParsersAction) -> None:
    approver = sub.add_parser("approver", help="Telegram and page approvers")
    asub = approver.add_subparsers(dest="action_group", required=True, metavar="<action>")

    add = asub.add_parser("add", help="add an approver (two-step verification attested)")
    add.add_argument("--tenant", required=True, help="tenant slug, e.g. tenant0")
    add.add_argument("--display-name", required=True)
    add.add_argument("--telegram-user-id", type=_telegram_id)
    add.add_argument("--user", help="link a Reflex username (page approvals)")
    add.add_argument("--attest-2sv", metavar="NOTE",
                     help="required: how two-step verification was confirmed")
    add.set_defaults(handler=cmd_add, command="approver add")

    remove = asub.add_parser("remove", help="deactivate an approver")
    remove.add_argument("id", help="approver UUID")
    remove.set_defaults(handler=cmd_remove, command="approver remove")
