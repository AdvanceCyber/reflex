"""The event catalogue file agrees with spec 3.8, the constants and the DDL (REQ-LED-005).

``schemas/ledger-events.json`` is checked against the frozen spec table
itself (event names, subject keys with ``?`` for optional ones, payload field
names and S/I types), against ``reflex.constants.LEDGER_EVENTS`` and against
the ``ledger.event_type`` CHECK list of the newest migration that sets it.
Events added by an erratum (E-04, the uptime watchdog) are read from the
erratum's table in ``docs/spec/errata-phases-1-2.md``, in the same format.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from reflex.constants import LEDGER_EVENTS
from reflex.ledger.events import catalogue, schema_path

pytestmark = pytest.mark.at("AT-011")

ROOT = Path(__file__).resolve().parents[2]
SPEC = ROOT / "docs" / "spec" / "architecture-phases-1-2.md"
ERRATA = ROOT / "docs" / "spec" / "errata-phases-1-2.md"
MIGRATIONS = ROOT / "migrations" / "versions"
FIELD_RE = re.compile(r"\b([a-z][a-z0-9_]*) ([SI])\b")


def _table_rows(block: str) -> dict[str, tuple[set[str], set[str], dict[str, str]]]:
    table: dict[str, tuple[set[str], set[str], dict[str, str]]] = {}
    for line in block.splitlines():
        m = re.match(r"\s*\| `([a-z_]+)` \| ([^|]*) \| (.*) \|$", line)
        if not m:
            continue
        name, subjects, fields = m.groups()
        required, optional = set(), set()
        for key in re.findall(r"([a-z_]+)(\??)", subjects.replace("(none)", "")):
            (optional if key[1] else required).add(key[0])
        # decision_refused's cell continues with prose after the field list.
        fields = fields.split(". System variant")[0]
        table[name] = (required, optional, dict(FIELD_RE.findall(fields)))
    return table


def _spec_table() -> dict[str, tuple[set[str], set[str], dict[str, str]]]:
    text = SPEC.read_text(encoding="utf-8")
    start = text.index("### 3.8 Event catalogue")
    end = text.index("\nReason strings are fixed", start)
    table = _table_rows(text[start:end])
    errata = ERRATA.read_text(encoding="utf-8")
    start = errata.index("## E-04: uptime watchdog")
    end = errata.find("\n## E-", start + 1)
    table.update(_table_rows(errata[start: end if end != -1 else len(errata)]))
    return table


def _ddl_event_types() -> set[str]:
    """The ``event_type`` CHECK list of the newest migration that defines it."""
    for path in sorted(MIGRATIONS.glob("[0-9][0-9][0-9][0-9]_*.py"), reverse=True):
        ddl = path.read_text(encoding="utf-8")
        m = re.search(r"CHECK \(event_type IN \((.*?)\)\)", ddl, re.S)
        if m:
            return set(re.findall(r"'([a-z_]+)'", m.group(1)))
    raise AssertionError("no migration defines the event_type CHECK")


def _schema_type(prop: dict, defs: dict) -> str:
    if "$ref" in prop:
        prop = defs[prop["$ref"].rsplit("/", 1)[1]]
    if "anyOf" in prop:
        kinds = {_schema_type(p, defs) for p in prop["anyOf"]}
        assert len(kinds) == 1
        return kinds.pop()
    if "const" in prop:
        return "S" if isinstance(prop["const"], str) else "I"
    return {"string": "S", "integer": "I"}[prop["type"]]


def test_schema_file_is_found_in_the_checkout():
    assert schema_path() == ROOT / "schemas" / "ledger-events.json"


def test_event_list_matches_constants_and_ddl():
    doc = catalogue()
    assert tuple(doc["events"]) == LEDGER_EVENTS
    assert _ddl_event_types() == set(LEDGER_EVENTS)


@pytest.mark.skipif(not (SPEC.is_file() and ERRATA.is_file()),
                    reason="the design spec is kept with the deployment record, not in this repository")
def test_schema_matches_spec_table():
    doc = catalogue()
    defs = doc["$defs"]
    table = _spec_table()
    assert set(table) == set(LEDGER_EVENTS)
    for name, (required, optional, fields) in table.items():
        ev = doc["events"][name]
        subject, payload = ev["subject"], ev["payload"]
        assert set(subject["required"]) == required, name
        assert set(subject["properties"]) == required | optional, name
        assert subject["additionalProperties"] is False
        assert payload["additionalProperties"] is False
        assert set(payload["required"]) == set(payload["properties"]) == set(fields), name
        for field, kind in fields.items():
            assert _schema_type(payload["properties"][field], defs) == kind, (name, field)


def test_no_secret_bearing_field_exists():
    """REQ-LED-007: no secret, nonce value, JWT, signature or rollback token field."""
    doc = catalogue()
    banned = re.compile(r"token|secret|jwt|signature|password|^nonce$|nonce_value")
    for name, ev in doc["events"].items():
        for field in [*ev["payload"]["properties"], *ev["subject"]["properties"]]:
            assert not banned.search(field), (name, field)
            if "nonce" in field:
                assert field == "nonce_id", (name, field)
