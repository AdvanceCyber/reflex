"""Helpers for the playbook P1 tests (WP-12): P1 enablement, alert builders, ledger reads.

Test addresses are global unicast addresses that no seed file covers
(:func:`assert_unseeded` proves it against ``seeds/critical-infra.json`` and
``seeds/allowlist-estate.json``), so the RFC 5737 fixtures' non-global
addresses never reach checks 4 to 9 by accident.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import secrets
from pathlib import Path

from conftest import ROOT, TEST_AGENT_ID, TEST_AGENT_NAME, load_alert

P1_RULE = "101470"
SEEDS = ROOT / "seeds"
# Global unicast, outside every seeded range (checked by assert_unseeded).
GLOBAL_V4 = tuple(f"45.77.10.{n}" for n in range(1, 120))
GLOBAL_V6_NET = "2a01:4f8:c010:7a1::/64"
MACHINE_ENV = {"REFLEX_TEST_AGENT_ID": TEST_AGENT_ID}


def seeded_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for name in ("critical-infra.json", "allowlist-estate.json"):
        doc = json.loads((SEEDS / name).read_text(encoding="utf-8"))
        entries = doc["entries"] if isinstance(doc, dict) else doc
        nets += [ipaddress.ip_network(e["cidr"]) for e in entries]
    return nets


def assert_unseeded(*addresses: str) -> None:
    nets = seeded_networks()
    for text in addresses:
        address = ipaddress.ip_address(text)
        assert address.is_global, text
        assert not any(address.version == n.version and address in n for n in nets), text


def critical_entries() -> list[dict]:
    return json.loads((SEEDS / "critical-infra.json").read_text(encoding="utf-8"))["entries"]


def enable_p1(db, *, agents=(TEST_AGENT_ID,), rules=(P1_RULE,), dispatch: bool = True,
              attestation: bool = False, block_duration_s: int = 3600) -> None:
    """Enable P1 for tenant zero by direct database edit (the CLI path is WP-08's test)."""
    with db.connect("super") as conn:
        conn.execute(
            "UPDATE reflex.tenant_playbooks SET enabled = true, target_agent_ids = %s,"
            " trigger_rule_ids = %s, block_duration_s = %s, updated_by = 'test'",
            (list(agents), list(rules), block_duration_s))
        set_setting(conn, "dispatch_enabled", dispatch)
        set_setting(conn, "action_attestation", attestation)


def set_setting(conn, key: str, value) -> None:
    conn.execute(
        "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
        " VALUES (NULL, %s, %s::jsonb, 'test') ON CONFLICT (tenant_id, key)"
        " DO UPDATE SET value = EXCLUDED.value, updated_by = 'test'",
        (key, json.dumps(value)))


def disable_p1(db) -> None:
    with db.connect("super") as conn:
        conn.execute("UPDATE reflex.tenant_playbooks SET enabled = false, updated_by = 'test'")


def alert(srcip: str, *, agent_id: str = TEST_AGENT_ID, agent_name: str = TEST_AGENT_NAME,
          rule_id: str = P1_RULE, level: int = 10) -> dict:
    """The self-test fixture with a fresh alert ID and the given fields."""
    a = copy.deepcopy(load_alert("selftest_101470.json"))
    a["id"] = f"{secrets.randbelow(10**10)}.{secrets.randbelow(10**7)}"
    a["data"]["srcip"] = srcip
    a["agent"]["id"] = agent_id
    a["agent"]["name"] = agent_name
    a["rule"]["id"] = rule_id
    a["rule"]["level"] = level
    return a


async def post(machine, srcip: str, **fields) -> dict:
    """POST one alert; assert 202; return the response body."""
    resp = await machine.post(alert(srcip, **fields))
    assert resp.status_code == 202, resp.text
    return resp.json()


def ledger(source, event_type: str | None = None) -> list[tuple]:
    """``(seq, event_type, actor_type, actor_id, subject, payload)`` in seq order."""
    rows = source.query("SELECT seq, event_type, actor_type, actor_id, subject, payload"
                        " FROM reflex.ledger ORDER BY seq")
    return [r for r in rows if event_type is None or r[1] == event_type]


def skip_reasons(source) -> list[str]:
    return [r[5]["reason"] for r in ledger(source, "proposal_skipped")]


def last_outcome(source) -> tuple[str, dict]:
    """The newest ``proposal_created`` / ``proposal_skipped`` entry: (event_type, payload)."""
    rows = [r for r in ledger(source) if r[1] in ("proposal_created", "proposal_skipped")]
    assert rows, "no proposal outcome in the ledger"
    return rows[-1][1], rows[-1][5]


def runs(source) -> list[tuple]:
    return source.query("SELECT id, state, srcip::text, srcip_key FROM reflex.runs"
                        " ORDER BY created_at, id")


def write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")
