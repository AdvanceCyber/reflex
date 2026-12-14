"""``reflex playbook …`` and ``reflex test-agent …`` (spec 12.8, 10.3, 12.9, 3.6)
[REQ-PB-002, REQ-CISO-007, REQ-CISO-008].

All playbook commands act on tenant zero's ``tenant_playbooks`` row:

- ``playbook enable P1`` refuses ``test_agent_name_mismatch`` while the
  test-agent gate is failed or fails now, and ``attestation_required`` when a
  target agent is not ``REFLEX_TEST_AGENT_ID`` while
  ``settings.action_attestation`` is false (10.3 check 5);
- ``playbook disable P1`` always succeeds;
- ``playbook set-params P1 [--block-duration-s n] [--target-agent-ids a,b]
  [--trigger-rule-ids r1,r2 --note "<decoder review>"]`` validates the result
  against the published manifest's ``params_schema`` (exit 65), needs
  ``--note`` when it adds a rule ID (exit 64, REQ-CISO-008), applies check 5 to
  the target agents and the same gate refusal;
- ``playbook show`` prints every tenant's rows (read-only).

Check 5 runs before the schema validation, so any target that is not the
pinned test agent (for example ``000``, ``8`` or another agent's name) is refused
``attestation_required`` (QA ADV-GATE-06) and writes nothing.

``test-agent gate-status`` prints the 12.9 gate state (read-only);
``test-agent gate-clear --reason <s> [--accept-alert <id>]`` is the 12.9
recovery: it re-runs the gate with this process's pin, clears ``failed`` only
when the gate passes or ``--accept-alert`` names the newest mismatching alert
(which becomes the baseline), writes one ``config_changed`` and leaves
``dispatch_enabled`` false.
"""

from __future__ import annotations

import argparse
import json
import re
from typing import Any, Final

import psycopg
from jsonschema import Draft202012Validator

from reflex.cli.commands.dispatch import check_test_agent_gate
from reflex.cli.main import (
    EX_OK,
    Cli,
    actor,
    bad_input,
    check_reason,
    config_changed,
    get_setting,
    jcs,
    refuse,
    usage,
)
from reflex.constants import MANAGER_AGENT_ID, TENANT_ZERO_ID
from reflex.services import test_agent_gate

PLAYBOOK_KEY_RE: Final = re.compile(r"P[0-9]{1,3}")
NOTE_MAX: Final = 500

_ROW_SQL = (
    "SELECT tp.id, tp.enabled, tp.block_duration_s, tp.target_agent_ids, tp.trigger_rule_ids,"
    " tp.trigger_rule_notes, p.id"
    " FROM reflex.tenant_playbooks tp JOIN reflex.playbooks p ON p.id = tp.playbook_id"
    " WHERE tp.tenant_id = %s AND p.key = %s FOR UPDATE OF tp"
)
_MANIFEST_SQL = (
    "SELECT manifest FROM reflex.playbook_versions WHERE playbook_id = %s"
    " ORDER BY version DESC LIMIT 1"
)


def _key(text: str) -> str:
    if not PLAYBOOK_KEY_RE.fullmatch(text):
        raise argparse.ArgumentTypeError("playbook key must look like P1")
    return text


def _id_list(text: str) -> list[str]:
    return [] if text.strip() == "" else [part.strip() for part in text.split(",")]


def _lock_row(conn: psycopg.Connection, key: str) -> dict[str, Any]:
    row = conn.execute(_ROW_SQL, (TENANT_ZERO_ID, key)).fetchone()
    if row is None:
        bad_input("unknown_playbook", f"tenant0 has no playbook {key}")
    names = ("id", "enabled", "block_duration_s", "target_agent_ids", "trigger_rule_ids",
             "trigger_rule_notes", "playbook_id")
    return dict(zip(names, row, strict=True))


def _params(row: dict[str, Any]) -> dict[str, Any]:
    return {"block_duration_s": row["block_duration_s"],
            "target_agent_ids": list(row["target_agent_ids"]),
            "trigger_rule_ids": list(row["trigger_rule_ids"])}


def validate_params(conn: psycopg.Connection, playbook_id: Any, params: dict[str, Any]) -> None:
    """Validate against the newest published manifest's ``params_schema`` (exit 65)."""
    manifest = conn.execute(_MANIFEST_SQL, (playbook_id,)).fetchone()[0]
    schema = {"type": "object", "properties": manifest["params_schema"],
              "required": sorted(manifest["params_schema"]), "additionalProperties": False}
    errors = sorted(Draft202012Validator(schema).iter_errors(params),
                    key=lambda e: list(e.absolute_path))
    if errors:
        where = ".".join(str(p) for p in errors[0].absolute_path) or "params"
        bad_input("invalid_params", f"{where}: {errors[0].message}")
    if MANAGER_AGENT_ID in params["target_agent_ids"]:
        bad_input("invalid_params", "target_agent_ids: the manager (000) is never a target")
    if len(set(params["target_agent_ids"])) != len(params["target_agent_ids"]) \
            or len(set(params["trigger_rule_ids"])) != len(params["trigger_rule_ids"]):
        bad_input("invalid_params", "agent and rule ID lists must not repeat an ID")


def check_attestation(cli: Cli, conn: psycopg.Connection, agents: list[str]) -> None:
    """10.3 check 5 for the CLI: while attestation is off, only the pinned test agent."""
    if get_setting(conn, "action_attestation") is True:
        return
    pin = cli.settings.test_agent_id
    others = [a for a in agents if a != pin]
    if others:
        refuse("attestation_required",
               "while action_attestation is false only REFLEX_TEST_AGENT_ID may be a target",
               agents=others)


def cmd_enable(cli: Cli, args: argparse.Namespace) -> int:
    conn = cli.conn()
    with conn.transaction():
        row = _lock_row(conn, args.key)
        if row["enabled"]:
            cli.emit({"playbook": args.key, "enabled": True, "changed": False})
            return EX_OK
        check_test_agent_gate(cli, conn)
        params = _params(row)
        check_attestation(cli, conn, params["target_agent_ids"])
        validate_params(conn, row["playbook_id"], params)
        conn.execute("UPDATE reflex.tenant_playbooks SET enabled = true, updated_at = now(),"
                     " updated_by = %s WHERE id = %s", (actor(args.command), row["id"]))
        seq = config_changed(conn, args.command, f"playbook.{args.key}.enabled", jcs(False),
                             jcs(True), "playbook enabled")
    cli.emit({"playbook": args.key, "enabled": True, "changed": True, "ledger_seq": seq})
    return EX_OK


def cmd_disable(cli: Cli, args: argparse.Namespace) -> int:
    conn = cli.conn()
    with conn.transaction():
        row = _lock_row(conn, args.key)
        if not row["enabled"]:
            cli.emit({"playbook": args.key, "enabled": False, "changed": False})
            return EX_OK
        conn.execute("UPDATE reflex.tenant_playbooks SET enabled = false, updated_at = now(),"
                     " updated_by = %s WHERE id = %s", (actor(args.command), row["id"]))
        seq = config_changed(conn, args.command, f"playbook.{args.key}.enabled", jcs(True),
                             jcs(False), "playbook disabled")
    cli.emit({"playbook": args.key, "enabled": False, "changed": True, "ledger_seq": seq})
    return EX_OK


def cmd_set_params(cli: Cli, args: argparse.Namespace) -> int:
    if args.block_duration_s is None and args.target_agent_ids is None \
            and args.trigger_rule_ids is None:
        usage("no_params", "give at least one of --block-duration-s, --target-agent-ids, "
                           "--trigger-rule-ids")
    if args.note is not None and args.trigger_rule_ids is None:
        usage("note_without_rules", "--note records a decoder review for --trigger-rule-ids")
    if args.note is not None and (not 1 <= len(args.note) <= NOTE_MAX
                                  or not args.note.isprintable()):
        usage("invalid_note", f"--note must be 1-{NOTE_MAX} printable characters")
    conn = cli.conn()
    with conn.transaction():
        row = _lock_row(conn, args.key)
        check_test_agent_gate(cli, conn)
        old = _params(row)
        new = dict(old)
        if args.block_duration_s is not None:
            new["block_duration_s"] = args.block_duration_s
        if args.target_agent_ids is not None:
            new["target_agent_ids"] = _id_list(args.target_agent_ids)
        if args.trigger_rule_ids is not None:
            new["trigger_rule_ids"] = _id_list(args.trigger_rule_ids)
        check_attestation(cli, conn, new["target_agent_ids"])
        validate_params(conn, row["playbook_id"], new)
        added = [r for r in new["trigger_rule_ids"] if r not in old["trigger_rule_ids"]]
        if added and args.note is None:
            usage("note_required", "adding a trigger rule ID needs --note \"<decoder review>\" "
                                   "(REQ-CISO-008)")
        if new == old:
            cli.emit({"playbook": args.key, "params": new, "changed": False})
            return EX_OK
        notes = {k: v for k, v in dict(row["trigger_rule_notes"]).items()
                 if k in new["trigger_rule_ids"]}
        for rule in added:
            notes[rule] = args.note
        conn.execute(
            "UPDATE reflex.tenant_playbooks SET block_duration_s = %s, target_agent_ids = %s,"
            " trigger_rule_ids = %s, trigger_rule_notes = %s::jsonb, updated_at = now(),"
            " updated_by = %s WHERE id = %s",
            (new["block_duration_s"], new["target_agent_ids"], new["trigger_rule_ids"],
             json.dumps(notes), actor(args.command), row["id"]),
        )
        seq = config_changed(conn, args.command, f"playbook.{args.key}.params", jcs(old),
                             jcs(new), args.note or "parameters changed")
    cli.emit({"playbook": args.key, "params": new, "changed": True, "ledger_seq": seq})
    return EX_OK


def cmd_show(cli: Cli, args: argparse.Namespace) -> int:
    rows = cli.conn().execute(
        "SELECT t.slug, p.key, tp.enabled, tp.block_duration_s, tp.target_agent_ids,"
        " tp.trigger_rule_ids, tp.trigger_rule_notes, tp.updated_at, tp.updated_by"
        " FROM reflex.tenant_playbooks tp JOIN reflex.tenants t ON t.id = tp.tenant_id"
        " JOIN reflex.playbooks p ON p.id = tp.playbook_id ORDER BY t.slug, p.key"
    ).fetchall()
    out: dict[str, dict[str, Any]] = {}
    for slug, key, enabled, duration, agents, rules, notes, updated_at, updated_by in rows:
        out.setdefault(slug, {})[key] = {
            "enabled": enabled,
            "params": {"block_duration_s": duration},
            "target_agent_ids": list(agents),
            "trigger_rule_ids": list(rules),
            "trigger_rule_notes": notes,
            "updated_at": updated_at.isoformat(),
            "updated_by": updated_by,
        }
    cli.emit(out)
    return EX_OK


def cmd_gate_status(cli: Cli, args: argparse.Namespace) -> int:
    cli.emit(test_agent_gate.status(cli.conn(), cli.settings))
    return EX_OK


def cmd_gate_clear(cli: Cli, args: argparse.Namespace) -> int:
    reason = check_reason(args.reason)
    conn = cli.conn()
    try:
        with conn.transaction():
            new, seq = test_agent_gate.clear(
                conn, cli.settings, reason=reason, accept_alert=args.accept_alert,
                actor_id=actor(args.command), tenant_id=TENANT_ZERO_ID)
    except test_agent_gate.GateNotFailed:
        refuse("test_agent_gate_not_failed", "the test-agent identity gate has not failed")
    except test_agent_gate.GateStillFailing as exc:
        refuse("test_agent_name_mismatch",
               "the gate still fails; fix the pin, or pass --accept-alert with the newest"
               " mismatching alert ID after investigating it", alert_id=exc.alert_id)
    cli.emit({"test_agent_gate": new, "changed": True, "ledger_seq": seq,
              "dispatch_enabled": get_setting(conn, "dispatch_enabled") is True})
    return EX_OK


def _block_duration(text: str) -> int:
    if not text.isascii() or not text.lstrip("-").isdigit():
        raise argparse.ArgumentTypeError("block duration must be an integer number of seconds")
    return int(text)


def register(sub: argparse._SubParsersAction) -> None:
    playbook = sub.add_parser("playbook", help="per-tenant playbook enablement")
    psub = playbook.add_subparsers(dest="action_group", required=True, metavar="<action>")
    for action, handler in (("enable", cmd_enable), ("disable", cmd_disable)):
        p = psub.add_parser(action)
        p.add_argument("key", type=_key)
        p.set_defaults(handler=handler, command=f"playbook {action}")
    params = psub.add_parser("set-params", help="change P1 parameters")
    params.add_argument("key", type=_key)
    params.add_argument("--block-duration-s", type=_block_duration)
    params.add_argument("--target-agent-ids", metavar="A,B")
    params.add_argument("--trigger-rule-ids", metavar="R1,R2")
    params.add_argument("--note", help="decoder review note, required when adding a rule ID")
    params.set_defaults(handler=cmd_set_params, command="playbook set-params")
    show = psub.add_parser("show", help="print every tenant's playbook rows")
    show.set_defaults(handler=cmd_show, command="playbook show")

    agent = sub.add_parser("test-agent", help="test-agent identity gate (section 12.9)")
    asub = agent.add_subparsers(dest="action_group", required=True, metavar="<action>")
    status = asub.add_parser("gate-status", help="print the gate state")
    status.set_defaults(handler=cmd_gate_status, command="test-agent gate-status")
    clear = asub.add_parser("gate-clear", help="recover from a gate failure")
    clear.add_argument("--reason", required=True)
    clear.add_argument("--accept-alert", metavar="ALERT_ID")
    clear.set_defaults(handler=cmd_gate_clear, command="test-agent gate-clear")
