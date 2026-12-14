"""``reflex keys …`` and ``reflex security …`` (spec 5.3.4, 10.4, 12.8)
[REQ-SEC-009, REQ-SEC-015, REQ-CISO-026, REQ-CISO-013].

- ``keys status`` prints, for each ring file mounted in this container, the
  kids present and the active kid, and for the single dispatch key only
  whether it is present; never key material `[REQ-SEC-009]`.
- ``keys retire-check --ring rollback --kid <k>`` counts runs that reference
  ``k`` in ``runs.rollback_key_id`` in a non-terminal state (any state other
  than ``denied``, ``expired``, ``dispatch_blocked``, ``dispatch_failed``,
  ``rolled_back``, or ``failed`` with empty ``affected_agents``); exit 0 only
  when that count is zero. The intake and engine rings retire on the
  ``auth_kid_used`` log counter instead (5.3.4), so the command refuses them.
- ``security leak-scan-db --since <iso>`` reads fixed-string patterns on stdin
  (refusing a terminal), scans the DB-resident text of 10.4 with them and the
  three 10.4 expressions, prints counts only, and exits 1 on any match.
- ``security leak-export --kind tokens --since <iso>`` (runs in
  ``reflex-worker``, which holds the dispatch key and the rollback ring) writes
  one value per line: the rollback token of every run created since ``<iso>``
  that has a ``rollback_key_id`` (recomputed as in 5.5.4), then the dispatch JWT
  of every nonce issued since ``<iso>``, rebuilt byte-identical from
  ``claims_json`` (5.5.2). It refuses (exit 1, nothing written) when stdout is a
  terminal, and when a run names a rollback kid that is no longer in the ring
  (a scan with a value it cannot rebuild would pass falsely). Every value is
  computed before the first line is written.
"""

from __future__ import annotations

import argparse
import re
from collections.abc import Iterable
from typing import Final

from reflex.cli.commands.status import parse_since
from reflex.cli.main import EX_OK, EX_REFUSED, Cli, bad_input, refuse, usage
from reflex.constants import KID_RE, RUN_FAILED, RUN_TERMINAL_STATES
from reflex.crypto import keyring, rollback_token
from reflex.crypto.keyring import KeyringError
from reflex.secretfiles import SecretFileError, read_secret, require_secret
from reflex.services import dispatch

RINGS: Final = (("intake", "intake_hmac_keyring"), ("engine", "engine_jwt_keyring"),
                ("rollback", "rollback_token_keyring"))
SINGLE_KEYS: Final = (("dispatch", "dispatch_jwt_key"),)

# 10.4 expressions scanned on top of the fixed strings (AT-020 full scope).
LEAK_EXPRESSIONS: Final = (
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}"),
    re.compile(r"bot[0-9]+:[A-Za-z0-9_-]{30,}"),
    re.compile(r"[0-9]{8,10}:[A-Za-z0-9_-]{35}"),
    re.compile(r"v1;active=k[0-9]{1,4}"),
)
MAX_PATTERNS: Final = 100_000
_FETCH_BATCH: Final = 1000

_RETIRE_SQL = (
    "SELECT count(*) FROM reflex.runs WHERE rollback_key_id = %s"
    " AND state <> ALL(%s)"
    " AND NOT (state = %s AND pg_catalog.cardinality(affected_agents) = 0)"
)


def cmd_status(cli: Cli, args: argparse.Namespace) -> int:
    directory = cli.settings.secrets_dir
    rings: dict[str, object] = {}
    invalid = False
    for label, name in RINGS:
        if not (directory / name).exists():
            rings[label] = "not_mounted"
            continue
        try:
            value = read_secret(name, directory)
            if value is None:
                raise KeyringError(f"{name} is empty")
            rings[label] = keyring.parse(value, name=name).describe()
        except (SecretFileError, KeyringError) as exc:
            rings[label] = {"invalid": str(exc)}
            invalid = True
    singles: dict[str, object] = {}
    for label, name in SINGLE_KEYS:
        if not (directory / name).exists():
            singles[label] = "not_mounted"
            continue
        try:
            value = read_secret(name, directory)
            if value is None:
                raise KeyringError(f"{name} is empty")
            keyring.parse_single(value, name=name)
            singles[label] = {"present": True}
        except (SecretFileError, KeyringError) as exc:
            singles[label] = {"invalid": str(exc)}
            invalid = True
    cli.emit({"rings": rings, "single_keys": singles})
    return EX_REFUSED if invalid else EX_OK


def cmd_retire_check(cli: Cli, args: argparse.Namespace) -> int:
    if args.ring != "rollback":
        usage("retire_check_rollback_only",
              "intake and engine kids retire after one day with no auth_kid_used count "
              "(section 5.3.4); retire-check applies to the rollback ring")
    if not KID_RE.fullmatch(args.kid):
        bad_input("invalid_kid", "kid must match ^k[0-9]{1,4}$")
    count = cli.conn().execute(
        _RETIRE_SQL, (args.kid, sorted(RUN_TERMINAL_STATES), RUN_FAILED)).fetchone()[0]
    cli.emit({"ring": args.ring, "kid": args.kid, "non_terminal_runs": count,
              "retire_ok": count == 0})
    return EX_OK if count == 0 else EX_REFUSED


def _read_patterns(cli: Cli) -> list[str]:
    if cli.stdin.isatty():
        refuse("stdin_is_terminal", "pipe the pattern file into stdin; a terminal is refused")
    patterns = []
    for line in cli.stdin:
        value = line.rstrip("\r\n")
        if value:
            patterns.append(value)
        if len(patterns) > MAX_PATTERNS:
            bad_input("too_many_patterns", f"more than {MAX_PATTERNS} patterns")
    return patterns


def _matches(text: str | None, patterns: list[str]) -> bool:
    if not text:
        return False
    return any(p in text for p in patterns) or any(rx.search(text) for rx in LEAK_EXPRESSIONS)


def _count(rows: Iterable[tuple], patterns: list[str]) -> int:
    return sum(1 for row in rows if any(_matches(v, patterns) for v in row))


def cmd_leak_scan_db(cli: Cli, args: argparse.Namespace) -> int:
    since = parse_since(args.since)
    patterns = _read_patterns(cli)
    conn = cli.conn()
    counts: dict[str, int] = {}
    with conn.transaction():
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        queries = (
            ("ledger", "SELECT payload::text FROM reflex.ledger WHERE occurred_at >= %s", (since,)),
            ("telegram_messages",
             "SELECT desired_text, last_error FROM reflex.telegram_messages", ()),
            ("dispatch_attempts", "SELECT error_class FROM reflex.dispatch_attempts", ()),
            ("runs", "SELECT state_reason FROM reflex.runs", ()),
        )
        for name, query, params in queries:
            total = 0
            with conn.cursor(name=f"leak_{name}") as cur:
                cur.itersize = _FETCH_BATCH
                cur.execute(query, params)
                total = _count(cur, patterns)
            counts[name] = total
    cli.emit(counts, indent=None)
    return EX_REFUSED if any(counts.values()) else EX_OK


_EXPORT_RUNS_SQL = (
    "SELECT id, action->>'srcip', action->>'agent_id', rollback_key_id FROM reflex.runs"
    " WHERE created_at >= %s AND rollback_key_id IS NOT NULL ORDER BY created_at, id"
)
_EXPORT_NONCES_SQL = (
    "SELECT n.claims_json, r.id, r.action->>'srcip', r.action->>'agent_id', r.rollback_key_id"
    " FROM reflex.nonces n JOIN reflex.runs r ON r.id = n.run_id"
    " WHERE n.issued_at >= %s ORDER BY n.issued_at, n.id"
)


def _export_keys(cli: Cli) -> tuple[bytes, keyring.KeyRing]:
    directory = cli.settings.secrets_dir
    try:
        key = keyring.parse_single(require_secret("dispatch_jwt_key", directory),
                                   name="dispatch_jwt_key")
        ring = keyring.parse(require_secret("rollback_token_keyring", directory),
                             name="rollback_token_keyring")
    except (SecretFileError, KeyringError) as exc:
        refuse("keys_unavailable", str(exc))
    return key, ring


def cmd_leak_export(cli: Cli, args: argparse.Namespace) -> int:
    if cli.stdout.isatty():
        refuse("stdout_is_terminal",
               "redirect stdout into the /dev/shm pattern file; a terminal is refused")
    since = parse_since(args.since)
    key, ring = _export_keys(cli)
    conn = cli.conn()
    values: list[str] = []
    with conn.transaction():
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        runs = conn.execute(_EXPORT_RUNS_SQL, (since,)).fetchall()
        nonces = conn.execute(_EXPORT_NONCES_SQL, (since,)).fetchall()
    try:
        for run_id, srcip, agent_id, kid in runs:
            values.append(rollback_token.for_run(ring, kid, run_id, srcip, agent_id))
        for stored, run_id, srcip, agent_id, kid in nonces:
            rb_value = rollback_token.for_run(ring, kid, run_id, srcip, agent_id)
            values.append(dispatch.rebuild_token(stored, rb_value, key))
    except rollback_token.RollbackTokenError as exc:
        refuse("cannot_rebuild", str(exc))
    except (dispatch.DispatchError, ValueError) as exc:
        refuse("cannot_rebuild", type(exc).__name__)
    for value in values:
        cli.stdout.write(value + "\n")
    return EX_OK


def register(sub: argparse._SubParsersAction) -> None:
    keys = sub.add_parser("keys", help="key rings (no key material is printed)")
    ksub = keys.add_subparsers(dest="action_group", required=True, metavar="<action>")
    status = ksub.add_parser("status", help="kids present and active, per ring")
    status.set_defaults(handler=cmd_status, command="keys status")
    retire = ksub.add_parser("retire-check", help="may a rollback kid be removed?")
    retire.add_argument("--ring", required=True, choices=[label for label, _ in RINGS])
    retire.add_argument("--kid", required=True)
    retire.set_defaults(handler=cmd_retire_check, command="keys retire-check")

    security = sub.add_parser("security", help="leak scanning helpers (section 10.4)")
    ssub = security.add_subparsers(dest="action_group", required=True, metavar="<action>")
    export = ssub.add_parser("leak-export", help="captured token values for the leak scan")
    export.add_argument("--kind", required=True, choices=["tokens"])
    export.add_argument("--since", required=True, metavar="ISO")
    export.set_defaults(handler=cmd_leak_export, command="security leak-export")
    scan = ssub.add_parser("leak-scan-db", help="scan DB-resident text (patterns on stdin)")
    scan.add_argument("--since", required=True, metavar="ISO")
    scan.set_defaults(handler=cmd_leak_scan_db, command="security leak-scan-db")
