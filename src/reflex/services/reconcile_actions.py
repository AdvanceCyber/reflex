"""``reflex reconcile-actions``: what the test agent and the Wazuh API did against what Reflex claimed
(spec 12.6) [REQ-CISO-006].

``scripts/security/reconcile-actions.sh`` (root on the Reflex host) writes into ``/opt/reflex/exchange/reconcile-<ts>/``:

* ``rules.txt``: ``iptables -w -S REFLEX-DROP`` and ``ip6tables -w -S REFLEX-DROP6`` of the test agent;
* ``ar.log``: the test agent's ``active-responses.log`` (only its ``reflex-fw:`` lines are read, 8.3);
* ``api.jsonl``: the newest ``export-api-log.py`` output (``{"ts","user","method","path","status",
  "agents_list"}``);
* ``drills.jsonl`` (optional): one ``{"from","to","agent_id","evidence"}`` line per AT-086 drill.

Cases (each named in the output; any case means exit 1):

* ``orphan``: an ``add``/``unblock`` log line, an API call or a chain rule whose run has no
  ``nonce_claimed`` of the matching purpose (``add`` and rules need ``act``, ``unblock`` needs
  ``rollback``), unknown UUIDs included. An API call carries no run ID (the export holds no body), so it
  is matched to an unused ``nonce_claimed`` of a run whose ``agent_id`` equals ``agents_list`` and whose
  claim time lies within ``[ts - 300 s, ts + 5 s]`` (the n8n execution calls Wazuh after its claim and
  within the dispatch token's lifetime of at most 300 s; 5 s allows for clock skew between the two hosts).
  Exception (A-55): a non-2xx call whose ``agents_list`` is exactly the ``agent_id`` of a drills line and
  whose ``ts`` lies in that line's ``[from, to]`` counts as ``drill_denied``, not as a case.
* ``mismatch``: a rule or log line whose srcip differs from the run's action snapshot, or whose run
  targets an agent other than the pinned test agent (every rule and log line comes from the test agent);
  an API call that only a claim for another agent could explain.
* ``wrong_state``: a rule present for a run not in ``dispatched`` (with an accepted act claim),
  ``active``, ``callback_timeout``, ``failed``, ``rollback_pending``, ``rollback_dispatched`` or
  ``rollback_failed``.

Clean output is ``{"ok":true,"rules":n,"ar_lines":m,"api_calls":k,"drill_denied":d}``.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psycopg

from reflex.services.reconcile import ReconcileInputError, parse_instant

UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
UUID_RE = re.compile(f"^{UUID}$")
CHAINS = ("REFLEX-DROP", "REFLEX-DROP6")
RULE_RE = re.compile(r'^-A (\S+) -s (\S+) -m comment --comment ("?)([^"\s]+)\3 -j DROP$')
COMMENT_RE = re.compile(f"^reflex:({UUID}):exp=([0-9]{{1,10}})$")
AR_RE = re.compile(r"^(\S+) reflex-fw: (\S+) run=(\S+) ip=(\S+) exp=(\S+) result=(.*)$")
AR_TAG = " reflex-fw: "
CHECKED_MODES = {"add": "act", "unblock": "rollback"}
UNEXPECTED_MODES = {"-", "delete"}          # refused input or an execd delete: no run to account for
LIVE_RULE_STATES = frozenset({"active", "callback_timeout", "failed", "rollback_pending",
                              "rollback_dispatched", "rollback_failed", "dispatched"})
API_WINDOW_BEFORE_S = 300
API_SKEW_S = 5
_API_KEYS = {"ts", "user", "method", "path", "status", "agents_list"}
_DRILL_KEYS = {"from", "to", "agent_id", "evidence"}
AGENT_RE = re.compile(r"^[0-9]{3,5}$")

_RUNS_SQL = ("SELECT id::text, state, agent_id, host(srcip), action FROM reflex.runs"
             " WHERE id = ANY(%s::uuid[])")
_CLAIMS_SQL = ("SELECT subject->>'run_id', payload->>'purpose', occurred_at FROM reflex.ledger"
               " WHERE event_type = 'nonce_claimed' AND subject->>'run_id' = ANY(%s::text[])")
_WINDOW_CLAIMS_SQL = (
    "SELECT l.seq, l.subject->>'run_id', l.payload->>'purpose', l.occurred_at, r.agent_id"
    " FROM reflex.ledger l JOIN reflex.runs r ON r.id = (l.subject->>'run_id')::uuid"
    " WHERE l.event_type = 'nonce_claimed' AND l.occurred_at BETWEEN %s AND %s ORDER BY l.seq"
)


@dataclass
class Rule:
    chain: str
    source: str
    run_id: str | None
    line: str


@dataclass
class ArLine:
    mode: str
    run_id: str
    ip: str
    line: str


@dataclass
class ApiCall:
    at: dt.datetime
    ts: str
    status: int
    agents_list: str


@dataclass
class Drill:
    start: dt.datetime
    end: dt.datetime
    agent_id: str


@dataclass
class Report:
    cases: list[dict[str, Any]] = field(default_factory=list)

    def add(self, case: str, source: str, run_id: str | None, detail: str) -> None:
        self.cases.append({"case": case, "source": source, "run_id": run_id, "detail": detail})


# --------------------------------------------------------------------------- parsing
def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ReconcileInputError(f"{path.name}: unreadable ({exc.__class__.__name__})") from None


def parse_rules(text: str) -> list[Rule]:
    rules = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("-A "):
            continue
        parts = line.split()
        if len(parts) < 2 or parts[1] not in CHAINS:
            continue
        m = RULE_RE.match(line)
        comment = COMMENT_RE.match(m.group(4)) if m else None
        rules.append(Rule(chain=parts[1], source=m.group(2) if m else "",
                          run_id=comment.group(1) if comment else None, line=line))
    return rules


def parse_ar(text: str) -> tuple[list[ArLine], list[str]]:
    """The ``reflex-fw:`` lines; malformed ones are returned separately (they become orphans)."""
    lines, malformed = [], []
    for raw in text.splitlines():
        if AR_TAG not in raw:
            continue
        m = AR_RE.match(raw.strip())
        if not m:
            malformed.append(raw.strip())
            continue
        lines.append(ArLine(mode=m.group(2), run_id=m.group(3), ip=m.group(4), line=raw.strip()))
    return lines, malformed


def _jsonl(path: Path, keys: set[str]) -> list[tuple[int, dict[str, Any]]]:
    out = []
    for number, line in enumerate(_read(path).splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            raise ReconcileInputError(f"{path.name}: line {number} is not JSON") from None
        if not isinstance(obj, dict) or set(obj) != keys:
            raise ReconcileInputError(f"{path.name}: line {number} must have exactly {sorted(keys)}")
        out.append((number, obj))
    return out


def parse_api(path: Path) -> list[ApiCall]:
    calls = []
    for number, obj in _jsonl(path, _API_KEYS):
        status = obj["status"]
        try:
            if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
                raise ValueError("status")
            if not isinstance(obj["agents_list"], str):
                raise ValueError("agents_list")
            at = parse_instant(obj["ts"])
        except ValueError:
            raise ReconcileInputError(f"{path.name}: line {number} has a malformed field") from None
        if obj["user"] != "reflex-n8n" or obj["method"] != "PUT" or obj["path"] != "/active-response":
            raise ReconcileInputError(f"{path.name}: line {number} is not a reflex-n8n PUT /active-response")
        calls.append(ApiCall(at=at, ts=obj["ts"], status=status, agents_list=obj["agents_list"]))
    return calls


def parse_drills(path: Path) -> list[Drill]:
    if not path.exists():
        return []
    drills = []
    for number, obj in _jsonl(path, _DRILL_KEYS):
        try:
            if not isinstance(obj["agent_id"], str) or not AGENT_RE.match(obj["agent_id"]):
                raise ValueError("agent_id")
            start, end = parse_instant(obj["from"]), parse_instant(obj["to"])
            if end < start:
                raise ValueError("window")
        except ValueError:
            raise ReconcileInputError(f"{path.name}: line {number} has a malformed field") from None
        drills.append(Drill(start=start, end=end, agent_id=obj["agent_id"]))
    return drills


def _same_ip(a: str, b: str | None) -> bool:
    if b is None:
        return False
    try:
        return ipaddress.ip_network(a, strict=False).network_address == ipaddress.ip_address(b)
    except ValueError:
        return False


def _snapshot_ip(run: tuple[str, str, str, str, Any]) -> str | None:
    action = run[4]
    if isinstance(action, str):
        action = json.loads(action)
    value = action.get("srcip") if isinstance(action, dict) else None
    return value if isinstance(value, str) else run[3]


# --------------------------------------------------------------------------- reconciliation
def reconcile_actions(conn: psycopg.Connection, directory: Path,
                      test_agent_id: str | None) -> dict[str, Any]:
    """Compare the four inputs with the database (read-only) and return the result object."""
    for name in ("rules.txt", "ar.log", "api.jsonl"):
        if not (directory / name).is_file():
            raise ReconcileInputError(f"{name} is missing from {directory}")
    rules = parse_rules(_read(directory / "rules.txt"))
    ar_lines, malformed = parse_ar(_read(directory / "ar.log"))
    calls = parse_api(directory / "api.jsonl")
    drills = parse_drills(directory / "drills.jsonl")

    run_ids = sorted({r.run_id for r in rules if r.run_id}
                     | {a.run_id for a in ar_lines if UUID_RE.match(a.run_id)})
    runs = {row[0]: row for row in conn.execute(_RUNS_SQL, (run_ids,)).fetchall()} if run_ids else {}
    claims: dict[tuple[str, str], int] = {}
    if run_ids:
        for run_id, purpose, _at in conn.execute(_CLAIMS_SQL, (run_ids,)).fetchall():
            claims[(run_id, purpose)] = claims.get((run_id, purpose), 0) + 1

    report = Report()
    for line in malformed:
        report.add("orphan", "ar_log", None, f"unparseable reflex-fw line: {line}")
    for rule in rules:
        _check_rule(rule, runs, claims, test_agent_id, report)
    for entry in ar_lines:
        _check_ar(entry, runs, claims, test_agent_id, report)
    drill_denied = _check_api(conn, calls, drills, report)

    counts = {"rules": len(rules), "ar_lines": len(ar_lines) + len(malformed),
              "api_calls": len(calls), "drill_denied": drill_denied}
    if report.cases:
        return {"ok": False, "cases": report.cases, **counts}
    return {"ok": True, **counts}


def _check_rule(rule: Rule, runs: dict, claims: dict, test_agent_id: str | None,
                report: Report) -> None:
    if rule.run_id is None:
        report.add("orphan", "rule", None, f"rule without a Reflex comment: {rule.line}")
        return
    run = runs.get(rule.run_id)
    if run is None or not claims.get((rule.run_id, "act")):
        report.add("orphan", "rule", rule.run_id,
                   f"no nonce_claimed(act) for run {rule.run_id}: {rule.line}")
        return
    if not _same_ip(rule.source, _snapshot_ip(run)) or run[2] != test_agent_id:
        report.add("mismatch", "rule", rule.run_id,
                   f"rule source {rule.source} on the test agent vs snapshot srcip "
                   f"{_snapshot_ip(run)} agent {run[2]}")
    if run[1] not in LIVE_RULE_STATES:
        report.add("wrong_state", "rule", rule.run_id,
                   f"rule present while run {rule.run_id} is {run[1]}")


def _check_ar(entry: ArLine, runs: dict, claims: dict, test_agent_id: str | None,
              report: Report) -> None:
    if entry.mode in UNEXPECTED_MODES:
        report.add("orphan", "ar_log", None, f"reflex-fw invocation with no run: {entry.line}")
        return
    purpose = CHECKED_MODES.get(entry.mode)
    if purpose is None:          # sweep lines: the rule they remove was checked through its add line
        return
    run = runs.get(entry.run_id) if UUID_RE.match(entry.run_id) else None
    if run is None or not claims.get((entry.run_id, purpose)):
        report.add("orphan", "ar_log", entry.run_id if UUID_RE.match(entry.run_id) else None,
                   f"no nonce_claimed({purpose}) for run {entry.run_id}: {entry.line}")
        return
    ip_ok = entry.ip == "-" or _same_ip(entry.ip, _snapshot_ip(run))
    if not ip_ok or run[2] != test_agent_id:
        report.add("mismatch", "ar_log", entry.run_id,
                   f"log ip {entry.ip} on the test agent vs snapshot srcip {_snapshot_ip(run)} "
                   f"agent {run[2]}")


def _check_api(conn: psycopg.Connection, calls: list[ApiCall], drills: list[Drill],
               report: Report) -> int:
    if not calls:
        return 0
    lo = min(c.at for c in calls) - dt.timedelta(seconds=API_WINDOW_BEFORE_S)
    high = max(c.at for c in calls) + dt.timedelta(seconds=API_SKEW_S)
    claims = conn.execute(_WINDOW_CLAIMS_SQL, (lo, high)).fetchall()
    used: set[int] = set()
    drill_denied = 0
    for call in sorted(calls, key=lambda c: c.at):
        window = [c for c in claims
                  if call.at - dt.timedelta(seconds=API_WINDOW_BEFORE_S) <= c[3]
                  <= call.at + dt.timedelta(seconds=API_SKEW_S) and c[0] not in used]
        exact = [c for c in window if c[4] == call.agents_list]
        if exact:
            used.add(exact[0][0])
            continue
        if not 200 <= call.status <= 299 and any(
                d.agent_id == call.agents_list and d.start <= call.at <= d.end for d in drills):
            drill_denied += 1
            continue
        if window:
            report.add("mismatch", "api", None,
                       f"PUT /active-response agents_list={call.agents_list} status={call.status} "
                       f"at {call.ts}: the only claims in its window are for other agents")
        else:
            report.add("orphan", "api", None,
                       f"PUT /active-response agents_list={call.agents_list} status={call.status} "
                       f"at {call.ts} with no nonce_claimed in its window")
    return drill_denied
