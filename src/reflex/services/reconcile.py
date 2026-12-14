"""``reflex reconcile``: the manager's level >= 10 alerts against Reflex and against n8n delivery (spec 12.6)
[REQ-OPS-008].

Inputs are the two manager exports of section 12.6, copied to the Reflex host's ``/opt/reflex/exchange/`` (the worker sees
them read-only at ``/exchange``):

* ``--ids``: ``export-alerts.py`` output, JSON lines ``{"id","rule_id","level","timestamp"}``;
* ``--n8n-delivered``: ``export-n8n-delivered.py`` output, JSON lines ``{"rule_id","level","ts"}``.

Steps (12.6):

1. Reflex half: every exported ``id`` must exist in ``reflex.alerts`` for tenant zero under a manager name
   bound to tenant zero in ``REFLEX_INTAKE_KEY_BINDINGS``. The worker does not hold the intake ring
   (it is mounted only into ``reflex-machine``, 1.3), so "the manager bound to the active intake kid" is
   read as the managers of tenant zero's bindings; with no binding nothing matches and every exported ID
   is reported missing (fail closed).
2. Telegram half: for each exported alert, in timestamp order, take the first unused n8n line with the
   same ``rule_id`` and ``level`` and ``|ts - timestamp| <= 5 s``; list each alert with no match.
3. Residual: the count of n8n lines is at least the count of exported alerts.
4. Result ``{"missing_in_reflex":[...],"unmatched_n8n":[...],"counts":{"alerts":n,"n8n_200":m},"ok":b}``;
   ok only when both lists are empty and the count check holds.

Every exported alert must lie in ``[from, to]``; anything else in the inputs is bad input data.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg

from reflex.config import IntakeBinding
from reflex.constants import TENANT_ZERO_ID, TENANT_ZERO_SLUG

MATCH_WINDOW_S = 5
ALERT_ID_RE = re.compile(r"^[0-9]{1,20}(\.[0-9]{1,20})?$")       # P-02.2 id form
RULE_ID_RE = re.compile(r"^[0-9]{1,6}$")
_ALERT_KEYS = {"id", "rule_id", "level", "timestamp"}
_N8N_KEYS = {"rule_id", "level", "ts"}
_MISSING_SQL = (
    "SELECT x.id FROM unnest(%(ids)s::text[]) AS x(id)"
    " WHERE NOT EXISTS (SELECT 1 FROM reflex.alerts a WHERE a.tenant_id = %(tenant)s"
    " AND a.manager_name = ANY(%(managers)s::text[]) AND a.wazuh_alert_id = x.id)"
)


class ReconcileInputError(ValueError):
    """An export file is unreadable or holds a malformed line (CLI exit 65)."""


@dataclass(frozen=True)
class ExportedAlert:
    id: str
    rule_id: str
    level: int
    timestamp: str
    at: dt.datetime


@dataclass(frozen=True)
class N8nLine:
    rule_id: str
    level: int
    at: dt.datetime


def parse_instant(value: Any) -> dt.datetime:
    """An ISO 8601 instant with an explicit offset; also the Wazuh ``+0000`` form."""
    if not isinstance(value, str) or not value:
        raise ValueError("timestamp is not a string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    elif re.search(r"[+-]\d{4}$", text):
        text = text[:-2] + ":" + text[-2:]
    parsed = dt.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError("timestamp has no offset")
    return parsed.astimezone(dt.UTC)


def _level(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 16:
        raise ValueError("level is not an integer 0..16")
    return value


def _json_lines(path: Path, keys: set[str]) -> Iterable[tuple[int, dict[str, Any]]]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ReconcileInputError(f"{path.name}: unreadable ({exc.__class__.__name__})") from None
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            raise ReconcileInputError(f"{path.name}: line {number} is not JSON") from None
        if not isinstance(obj, dict) or set(obj) != keys:
            raise ReconcileInputError(f"{path.name}: line {number} must have exactly {sorted(keys)}")
        yield number, obj


def load_alerts(path: Path) -> list[ExportedAlert]:
    out = []
    for number, obj in _json_lines(path, _ALERT_KEYS):
        try:
            if not isinstance(obj["id"], str) or not ALERT_ID_RE.match(obj["id"]):
                raise ValueError("id")
            if not isinstance(obj["rule_id"], str) or not RULE_ID_RE.match(obj["rule_id"]):
                raise ValueError("rule_id")
            out.append(ExportedAlert(obj["id"], obj["rule_id"], _level(obj["level"]),
                                     obj["timestamp"], parse_instant(obj["timestamp"])))
        except ValueError:
            raise ReconcileInputError(f"{path.name}: line {number} has a malformed field") from None
    return out


def load_n8n(path: Path) -> list[N8nLine]:
    out = []
    for number, obj in _json_lines(path, _N8N_KEYS):
        try:
            if not isinstance(obj["rule_id"], str) or not RULE_ID_RE.match(obj["rule_id"]):
                raise ValueError("rule_id")
            out.append(N8nLine(obj["rule_id"], _level(obj["level"]), parse_instant(obj["ts"])))
        except ValueError:
            raise ReconcileInputError(f"{path.name}: line {number} has a malformed field") from None
    return out


def tenant_zero_managers(bindings: Mapping[str, IntakeBinding]) -> list[str]:
    return sorted({b.manager for b in bindings.values() if b.tenant == TENANT_ZERO_SLUG})


def match_n8n(alerts: list[ExportedAlert], lines: list[N8nLine]) -> list[ExportedAlert]:
    """Step 2: greedy first-unused match in timestamp order; returns the alerts with no line."""
    used = [False] * len(lines)
    order = sorted(range(len(lines)), key=lambda i: lines[i].at)
    unmatched = []
    for alert in sorted(alerts, key=lambda a: a.at):
        for i in order:
            line = lines[i]
            if used[i] or line.rule_id != alert.rule_id or line.level != alert.level:
                continue
            if abs((line.at - alert.at).total_seconds()) <= MATCH_WINDOW_S:
                used[i] = True
                break
        else:
            unmatched.append(alert)
    return unmatched


def reconcile(conn: psycopg.Connection, *, ids_file: Path, n8n_file: Path, start: dt.datetime,
              end: dt.datetime, bindings: Mapping[str, IntakeBinding]) -> dict[str, Any]:
    """Run steps 1 to 4 and return the 12.6 result object (read-only)."""
    if end <= start:
        raise ReconcileInputError("--to must be later than --from")
    alerts = load_alerts(ids_file)
    lines = load_n8n(n8n_file)
    outside = [a.id for a in alerts if not start <= a.at <= end]
    if outside:
        raise ReconcileInputError(f"{len(outside)} exported alert(s) lie outside [from, to]")
    ids = [a.id for a in alerts]
    rows = conn.execute(_MISSING_SQL, {"ids": ids, "tenant": TENANT_ZERO_ID,
                                       "managers": tenant_zero_managers(bindings)}).fetchall()
    missing_set = {r[0] for r in rows}
    missing = [a.id for a in sorted(alerts, key=lambda a: a.at) if a.id in missing_set]
    unmatched = [{"id": a.id, "rule_id": a.rule_id, "level": a.level, "timestamp": a.timestamp}
                 for a in match_n8n(alerts, lines)]
    counts = {"alerts": len(alerts), "n8n_200": len(lines)}
    ok = not missing and not unmatched and counts["n8n_200"] >= counts["alerts"]
    return {"missing_in_reflex": missing, "unmatched_n8n": unmatched, "counts": counts, "ok": ok}
