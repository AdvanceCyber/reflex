"""The admin CLI ``reflex`` (spec 2.2, 12.8) [REQ-OPS-007, REQ-OPS-012].

Run as ``docker compose -p reflex exec reflex-worker reflex <command>``. It
uses ``argparse`` only (2.2), connects as ``reflex_app`` with the worker's
``db_app_password`` (3.1), and follows the 12.8 rules:

- every state-changing command writes exactly one ``config_changed`` (actor
  type ``cli``, actor ID ``cli:<command>``) in the transaction that makes the
  change (:func:`config_changed`); a refused command writes nothing;
- exit codes: 0 done, 1 refused or failed check, 64 usage, 65 bad input data
  (78 when the process configuration itself is invalid, as for every Reflex
  process);
- results are JSON on stdout; a refusal or error is one JSON object
  ``{"error": "<code>", ...}`` on stderr, never a secret.

"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, NoReturn, TextIO

import psycopg
import rfc8785

from reflex import logs
from reflex.config import CONFIG_ERRORS, Settings, load_settings
from reflex.constants import EV_CONFIG_CHANGED, EX_CONFIG, TENANT_ZERO_ID
from reflex.db.pool import connect
from reflex.ledger.append import LedgerAppendError, append_events
from reflex.ledger.events import Event
from reflex.secretfiles import require_secret

log = logging.getLogger("reflex.cli")

SERVICE_NAME: Final = "reflex-cli"
EX_OK: Final = 0
EX_REFUSED: Final = 1
EX_USAGE: Final = 64
EX_DATAERR: Final = 65
REASON_MIN: Final = 10
REASON_MAX: Final = 500


class CliError(Exception):
    """A refusal or failure: ``code`` is the exit code, ``error`` the fixed error string."""

    def __init__(self, code: int, error: str, detail: str | None = None, **extra: Any) -> None:
        super().__init__(error if detail is None else f"{error}: {detail}")
        self.code = code
        self.error = error
        self.detail = detail
        self.extra = extra

    def body(self) -> dict[str, Any]:
        out: dict[str, Any] = {"error": self.error}
        if self.detail is not None:
            out["detail"] = self.detail
        out.update(self.extra)
        return out


def refuse(error: str, detail: str | None = None, **extra: Any) -> NoReturn:
    """Exit 1: refused or failed check, nothing changed."""
    raise CliError(EX_REFUSED, error, detail, **extra)


def bad_input(error: str, detail: str | None = None, **extra: Any) -> NoReturn:
    """Exit 65: bad input data."""
    raise CliError(EX_DATAERR, error, detail, **extra)


def usage(error: str, detail: str | None = None) -> NoReturn:
    """Exit 64: usage."""
    raise CliError(EX_USAGE, error, detail)


class _UsageError(Exception):
    pass


class CliParser(argparse.ArgumentParser):
    """argparse with exit 64 on a usage error (12.8), also used for every subparser."""

    def error(self, message: str) -> NoReturn:
        raise _UsageError(f"{self.prog}: {message}")


def check_reason(text: str) -> str:
    """A ``--reason`` of 10 to 500 characters (exit 64 otherwise)."""
    if not isinstance(text, str) or not REASON_MIN <= len(text) <= REASON_MAX \
            or not text.isprintable():
        usage("invalid_reason", f"--reason must be {REASON_MIN}-{REASON_MAX} printable characters")
    return text


def jcs(value: Any) -> str:
    """The RFC 8785 text of a JSON value, as ``config_changed`` ``old`` and ``new`` carry it."""
    return rfc8785.dumps(value).decode("utf-8")


# --------------------------------------------------------------------------
# Invocation context
# --------------------------------------------------------------------------
def _default_prompt(text: str) -> str:
    # getpass reads from the controlling terminal (/dev/tty), never echoing.
    return getpass.getpass(text)


@dataclass
class Cli:
    """One CLI invocation: environment, streams, settings and the database connection."""

    env: Mapping[str, str]
    stdout: TextIO
    stderr: TextIO
    stdin: TextIO
    prompt: Callable[[str], str] = _default_prompt
    _settings: Settings | None = field(default=None, repr=False)
    _conn: psycopg.Connection | None = field(default=None, repr=False)

    # Settings and database ------------------------------------------------
    @property
    def settings(self) -> Settings:
        if self._settings is None:
            self._settings = load_settings(self.env)
        return self._settings

    @property
    def test_mode(self) -> bool:
        return self.settings.test_mode

    def db_password(self) -> str:
        return require_secret("db_app_password", self.settings.secrets_dir)

    def conn(self) -> psycopg.Connection:
        """The ``reflex_app`` connection (autocommit; commands open explicit transactions)."""
        if self._conn is None:
            try:
                self._conn = connect(self.settings, password=self.db_password(),
                                     application_name=SERVICE_NAME, autocommit=True)
            except psycopg.OperationalError:
                refuse("db_unreachable", "cannot connect to the Reflex database")
        return self._conn

    def try_conn(self) -> psycopg.Connection | None:
        """Like :meth:`conn`, ``None`` when the database cannot be reached (``reflex status``)."""
        try:
            return self.conn()
        except CliError as exc:
            if exc.error == "db_unreachable":
                return None
            raise

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # Output ---------------------------------------------------------------
    def emit(self, obj: Any, *, indent: int | None = 2) -> None:
        """One JSON document on stdout."""
        self.stdout.write(json.dumps(obj, indent=indent, ensure_ascii=False) + "\n")

    def emit_line(self, obj: Any) -> None:
        """One compact JSON line on stdout (list and export output)."""
        self.stdout.write(json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n")

    def emit_error(self, body: Mapping[str, Any]) -> None:
        self.stderr.write(json.dumps(dict(body), ensure_ascii=False) + "\n")


# --------------------------------------------------------------------------
# Shared database helpers
# --------------------------------------------------------------------------
_GET_SETTING_SQL = "SELECT value FROM reflex.settings WHERE tenant_id IS NULL AND key = %s"
_LOCK_SETTING_SQL = _GET_SETTING_SQL + " FOR UPDATE"
_PUT_SETTING_SQL = (
    "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
    " VALUES (NULL, %s, %s::jsonb, %s)"
    " ON CONFLICT (tenant_id, key) DO UPDATE SET value = EXCLUDED.value,"
    " updated_at = now(), updated_by = EXCLUDED.updated_by"
)


def get_setting(conn: psycopg.Connection, key: str, *, lock: bool = False) -> Any:
    """A deployment-wide setting value (``None`` when absent); ``lock`` takes ``FOR UPDATE``."""
    row = conn.execute(_LOCK_SETTING_SQL if lock else _GET_SETTING_SQL, (key,)).fetchone()
    return None if row is None else row[0]


def put_setting(conn: psycopg.Connection, key: str, value: Any, updated_by: str) -> None:
    """Upsert a deployment-wide setting."""
    conn.execute(_PUT_SETTING_SQL, (key, json.dumps(value), updated_by))


def actor(command: str) -> str:
    """``cli:<command>``, the 12.8 actor ID and ``updated_by`` value."""
    return f"cli:{command}"


def config_changed(
    conn: psycopg.Connection, command: str, setting: str, old: str, new: str, note: str,
    *, tenant_id: str = TENANT_ZERO_ID,
) -> int:
    """Append the one ``config_changed`` of a CLI change; return its ``seq``.

    ``old`` and ``new`` are already-encoded strings (normally :func:`jcs` of the
    values; 10.2 and 5.9.2 define their own texts for two settings).
    """
    result = append_events(conn, Event(
        event_type=EV_CONFIG_CHANGED,
        tenant_id=tenant_id,
        actor_type="cli",
        actor_id=actor(command),
        payload={"setting": setting, "old": old, "new": new, "note": note},
    ))
    return result.entries[-1].seq


def tenant_id_of(conn: psycopg.Connection, slug: str) -> str:
    """Tenant UUID for a slug (exit 65 when unknown)."""
    row = conn.execute("SELECT id FROM reflex.tenants WHERE slug = %s", (slug,)).fetchone()
    if row is None:
        bad_input("unknown_tenant", f"no tenant with slug {slug!r}")
    return str(row[0])


# --------------------------------------------------------------------------
# Parser and entry points
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    from reflex.cli.commands import (
        allowlist,
        approver,
        dispatch,
        integrity,
        keys,
        ledger,
        playbook,
        reconcile,
        stats,
        status,
        telegram,
        user,
        watchdog,
    )

    parser = CliParser(prog="reflex", description="Reflex admin CLI (spec 12.8)")
    sub = parser.add_subparsers(dest="group", required=True, metavar="<command>")
    for module in (user, approver, allowlist, playbook, dispatch, integrity, telegram, status,
                   ledger, reconcile, stats, keys, watchdog):
        module.register(sub)
    return parser


def run(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    prompt: Callable[[str], str] | None = None,
) -> int:
    """Parse ``argv``, run the command, return the exit code (no logging setup)."""
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except _UsageError as exc:
        err.write(json.dumps({"error": "usage", "detail": str(exc)}) + "\n")
        return EX_USAGE
    except SystemExit as exc:  # --help
        return int(exc.code or 0) if isinstance(exc.code, int) else EX_USAGE
    cli = Cli(env=os.environ if env is None else env, stdout=out, stderr=err,
              stdin=stdin if stdin is not None else sys.stdin,
              prompt=prompt or _default_prompt)
    try:
        return int(args.handler(cli, args))
    except CliError as exc:
        cli.emit_error(exc.body())
        return exc.code
    except CONFIG_ERRORS as exc:
        cli.emit_error({"error": "config_error", "detail": str(exc)})
        return EX_CONFIG
    except LedgerAppendError as exc:
        logs.log_event(log, "ledger_append_failed", logging.ERROR,
                       sqlstate=exc.sqlstate or "", context=f"cli:{args.command}")
        cli.emit_error({"error": "ledger_append_failed", "sqlstate": exc.sqlstate or ""})
        return EX_REFUSED
    finally:
        cli.close()


def main() -> int:
    """Console script ``reflex``: JSON logs on stderr, results on stdout."""
    logs.configure(SERVICE_NAME, stream=sys.stderr)
    return run(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())
