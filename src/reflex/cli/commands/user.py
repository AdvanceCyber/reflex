"""``reflex user …`` and ``reflex session revoke-all`` (spec 12.8, 5.9.2, 5.9.4)
[REQ-OPS-007, REQ-SEC-005, REQ-SEC-006, REQ-CISO-020].

- ``user create <username> [--operator]``: prompts twice on the terminal; the
  password needs at least 15 characters and must not be in the bundled list
  ``reflex/data/common-passwords.txt`` (case-insensitive); stored as an
  argon2id hash with the 5.9.4 parameters.
- ``user passwd <username>``: new hash and ``roles_version + 1``.
- ``user unlock <username>``: clears the three lockout columns.
- ``user role add|remove <username> operator``: one ``user_roles`` row and
  ``roles_version + 1`` (sessions rotate on the next request, 5.9.2).
- ``session revoke-all``: ``revoked_at`` on every open session.

Each change writes one ``config_changed`` (settings ``user.<username>``,
``user_roles.<username>``, ``sessions``); no password or hash ever enters the
ledger, the output or a log line.
"""

from __future__ import annotations

import argparse
import functools
import re
from importlib import resources
from typing import Any, Final

from argon2 import PasswordHasher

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
from reflex.ledger.canonical import format_timestamp

USERNAME_RE: Final = re.compile(r"[a-z][a-z0-9._-]{2,31}")
PASSWORD_MIN: Final = 15
PASSWORD_MAX: Final = 1024  # the sign-in form's limit (5.9.4)
ROLE_OPERATOR: Final = "operator"
COMMON_PASSWORDS_FILE: Final = "common-passwords.txt"

# argon2id with the 5.9.4 parameters (the sign-in verify uses the same ones).
ARGON2_PARAMS: Final = {"time_cost": 3, "memory_cost": 65536, "parallelism": 4,
                        "hash_len": 32, "salt_len": 16}


def password_hasher() -> PasswordHasher:
    return PasswordHasher(**ARGON2_PARAMS)


@functools.lru_cache(maxsize=1)
def common_passwords() -> frozenset[str]:
    """The bundled list, lowercased; lines starting with ``#`` are comments."""
    text = resources.files("reflex").joinpath("data", COMMON_PASSWORDS_FILE).read_text(
        encoding="utf-8")
    return frozenset(line.strip().lower() for line in text.splitlines()
                     if line.strip() and not line.startswith("#"))


def check_password(password: str) -> None:
    """Length and common-list rules (exit 65 on failure; the value is never echoed)."""
    if len(password) < PASSWORD_MIN:
        bad_input("password_too_short", f"the password needs at least {PASSWORD_MIN} characters")
    if len(password) > PASSWORD_MAX:
        bad_input("password_too_long", f"the password may have at most {PASSWORD_MAX} characters")
    if password.lower() in common_passwords():
        bad_input("password_common", "the password is in the bundled common-password list")


def prompt_new_password(cli: Cli, username: str) -> str:
    first = cli.prompt(f"New password for {username}: ")
    second = cli.prompt(f"Repeat the password for {username}: ")
    if first != second:
        bad_input("password_mismatch", "the two passwords differ")
    check_password(first)
    return first


def check_username(username: str) -> str:
    if not USERNAME_RE.fullmatch(username):
        bad_input("invalid_username", "username must match ^[a-z][a-z0-9._-]{2,31}$")
    return username


_USER_SQL = (
    "SELECT id, tenant_id, roles_version, failed_login_count, failed_window_started_at,"
    " locked_until FROM reflex.users WHERE username = %s FOR UPDATE"
)


def _lock_user(conn: Any, username: str) -> dict[str, Any]:
    row = conn.execute(_USER_SQL, (username,)).fetchone()
    if row is None:
        refuse("unknown_user", f"no user {username!r}")
    keys = ("id", "tenant_id", "roles_version", "failed_login_count",
            "failed_window_started_at", "locked_until")
    return dict(zip(keys, row, strict=True))


def _roles(conn: Any, user_id: Any) -> list[str]:
    rows = conn.execute("SELECT role FROM reflex.user_roles WHERE user_id = %s ORDER BY role",
                        (user_id,)).fetchall()
    return [r[0] for r in rows]


def _ts(value: Any) -> str | None:
    return None if value is None else format_timestamp(value)


# --------------------------------------------------------------------------
# Handlers
# --------------------------------------------------------------------------
def cmd_create(cli: Cli, args: argparse.Namespace) -> int:
    username = check_username(args.username)
    conn = cli.conn()
    if conn.execute("SELECT 1 FROM reflex.users WHERE username = %s", (username,)).fetchone():
        refuse("user_exists", f"user {username!r} already exists")
    password = prompt_new_password(cli, username)
    password_hash = password_hasher().hash(password)
    del password
    command = args.command
    with conn.transaction():
        user_id = conn.execute(
            "INSERT INTO reflex.users (tenant_id, username, password_hash) VALUES (%s, %s, %s)"
            " ON CONFLICT (username) DO NOTHING RETURNING id",
            (TENANT_ZERO_ID, username, password_hash),
        ).fetchone()
        if user_id is None:
            refuse("user_exists", f"user {username!r} already exists")
        roles = []
        if args.operator:
            conn.execute(
                "INSERT INTO reflex.user_roles (tenant_id, user_id, role, granted_by)"
                " VALUES (%s, %s, %s, %s)",
                (TENANT_ZERO_ID, user_id[0], ROLE_OPERATOR, actor(command)),
            )
            roles = [ROLE_OPERATOR]
        new = {"active": True, "roles": roles, "roles_version": 1}
        seq = config_changed(conn, command, f"user.{username}", jcs(None), jcs(new),
                             "user created")
    cli.emit({"user_id": str(user_id[0]), "username": username, "roles": roles,
              "ledger_seq": seq})
    return EX_OK


def cmd_passwd(cli: Cli, args: argparse.Namespace) -> int:
    username = check_username(args.username)
    conn = cli.conn()
    if not conn.execute("SELECT 1 FROM reflex.users WHERE username = %s",
                        (username,)).fetchone():
        refuse("unknown_user", f"no user {username!r}")
    password = prompt_new_password(cli, username)
    password_hash = password_hasher().hash(password)
    del password
    with conn.transaction():
        user = _lock_user(conn, username)
        version = user["roles_version"]
        conn.execute(
            "UPDATE reflex.users SET password_hash = %s, roles_version = roles_version + 1,"
            " updated_at = now() WHERE id = %s",
            (password_hash, user["id"]),
        )
        seq = config_changed(conn, args.command, f"user.{username}",
                             jcs({"roles_version": version}),
                             jcs({"roles_version": version + 1}), "password changed")
    cli.emit({"username": username, "roles_version": version + 1, "ledger_seq": seq})
    return EX_OK


def cmd_unlock(cli: Cli, args: argparse.Namespace) -> int:
    username = check_username(args.username)
    conn = cli.conn()
    with conn.transaction():
        user = _lock_user(conn, username)
        old = {"failed_login_count": user["failed_login_count"],
               "failed_window_started_at": _ts(user["failed_window_started_at"]),
               "locked_until": _ts(user["locked_until"])}
        new = {"failed_login_count": 0, "failed_window_started_at": None, "locked_until": None}
        if old == new:
            cli.emit({"username": username, "changed": False})
            return EX_OK
        conn.execute(
            "UPDATE reflex.users SET failed_login_count = 0, failed_window_started_at = NULL,"
            " locked_until = NULL, updated_at = now() WHERE id = %s",
            (user["id"],),
        )
        seq = config_changed(conn, args.command, f"user.{username}", jcs(old), jcs(new),
                             "lockout cleared")
    cli.emit({"username": username, "changed": True, "ledger_seq": seq})
    return EX_OK


def cmd_role(cli: Cli, args: argparse.Namespace) -> int:
    username = check_username(args.username)
    conn = cli.conn()
    with conn.transaction():
        user = _lock_user(conn, username)
        before = _roles(conn, user["id"])
        if args.action == "add":
            if args.role in before:
                cli.emit({"username": username, "roles": before, "changed": False})
                return EX_OK
            conn.execute(
                "INSERT INTO reflex.user_roles (tenant_id, user_id, role, granted_by)"
                " VALUES (%s, %s, %s, %s)",
                (user["tenant_id"], user["id"], args.role, actor(args.command)),
            )
        else:
            if args.role not in before:
                cli.emit({"username": username, "roles": before, "changed": False})
                return EX_OK
            conn.execute("DELETE FROM reflex.user_roles WHERE user_id = %s AND role = %s",
                         (user["id"], args.role))
        conn.execute("UPDATE reflex.users SET roles_version = roles_version + 1,"
                     " updated_at = now() WHERE id = %s", (user["id"],))
        after = _roles(conn, user["id"])
        seq = config_changed(conn, args.command, f"user_roles.{username}", jcs(before),
                             jcs(after), f"role {args.role} {args.action}")
    cli.emit({"username": username, "roles": after, "changed": True, "ledger_seq": seq})
    return EX_OK


def cmd_revoke_all(cli: Cli, args: argparse.Namespace) -> int:
    conn = cli.conn()
    with conn.transaction():
        rows = conn.execute(
            "UPDATE reflex.sessions SET revoked_at = now() WHERE revoked_at IS NULL RETURNING id"
        ).fetchall()
        # 5.9.2 defines this entry's old and new texts literally.
        seq = config_changed(conn, args.command, "sessions", "open", "revoked",
                             f"{len(rows)} open sessions revoked")
    cli.emit({"revoked": len(rows), "ledger_seq": seq})
    return EX_OK


# --------------------------------------------------------------------------
# Parser
# --------------------------------------------------------------------------
def register(sub: argparse._SubParsersAction) -> None:
    user = sub.add_parser("user", help="operator accounts")
    user_sub = user.add_subparsers(dest="action_group", required=True, metavar="<action>")

    create = user_sub.add_parser("create", help="create a user (password prompted twice)")
    create.add_argument("username")
    create.add_argument("--operator", action="store_true", help="grant the operator role")
    create.set_defaults(handler=cmd_create, command="user create")

    passwd = user_sub.add_parser("passwd", help="set a new password")
    passwd.add_argument("username")
    passwd.set_defaults(handler=cmd_passwd, command="user passwd")

    unlock = user_sub.add_parser("unlock", help="clear the sign-in lockout")
    unlock.add_argument("username")
    unlock.set_defaults(handler=cmd_unlock, command="user unlock")

    role = user_sub.add_parser("role", help="grant or remove the operator role")
    role_sub = role.add_subparsers(dest="action", required=True, metavar="<add|remove>")
    for action in ("add", "remove"):
        p = role_sub.add_parser(action)
        p.add_argument("username")
        p.add_argument("role", choices=[ROLE_OPERATOR])
        p.set_defaults(handler=cmd_role, command=f"user role {action}")

    session = sub.add_parser("session", help="operator sessions")
    session_sub = session.add_subparsers(dest="action_group", required=True, metavar="<action>")
    revoke = session_sub.add_parser("revoke-all", help="revoke every open session")
    revoke.set_defaults(handler=cmd_revoke_all, command="session revoke-all")
