"""AT-002: intake validation, size limit, threshold and srcip handling (spec 5.4.2, 5.4.3).

[REQ-INTAKE-003, REQ-INTAKE-004, REQ-SEC-012, REQ-CISO-019] Includes ADV-INT-20
(413 before signature evaluation, capped read), ADV-INT-21 (non-finite numbers,
depth, top-level array) and ADV-INT-26 (SQL text stored verbatim). Every value
is sent signed with a valid key, so each case reaches the step it tests.
"""

from __future__ import annotations

import copy
import json

import pytest

from conftest import alert_body, load_alert
from reflex.domain.ip import parse_address, parse_srcip

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-002")]

SELFTEST = "selftest_101470.json"
LIMIT = 262_144


def _drop(alert: dict, dotted: str) -> dict:
    out = copy.deepcopy(alert)
    parent = out
    *path, last = dotted.split(".")
    for part in path:
        parent = parent[part]
    del parent[last]
    return out


def _set(alert: dict, dotted: str, value) -> dict:
    out = copy.deepcopy(alert)
    parent = out
    *path, last = dotted.split(".")
    for part in path:
        parent = parent[part]
    parent[last] = value
    return out


@pytest.mark.parametrize(
    "field",
    ["id", "timestamp", "rule.id", "rule.level", "rule.description", "agent.id", "agent.name",
     "manager.name", "rule", "agent"],
)
async def test_missing_required_field(machine, field):
    before = machine.counts()
    resp = await machine.post(_drop(load_alert(SELFTEST), field))
    assert resp.status_code == 422
    assert resp.json() == {"error": "invalid_request", "fields": [field]}
    assert machine.counts() == before


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("id", "abc"),
        ("id", 1797174609),
        ("id", "1797174609.2253669\n"),
        ("id", "1" * 21),
        ("timestamp", "2026-12-13 15:10:09"),
        ("timestamp", "2026-12-13T15:10:09+0000"),
        ("timestamp", "2026-13-13T15:10:09.860+0000"),
        ("rule.id", "abc"),
        ("rule.id", "1234567"),
        ("rule.id", 101470),
        ("rule.level", "10"),
        ("rule.level", 17),
        ("rule.level", -1),
        ("rule.level", True),
        ("rule.level", 10.0),
        ("rule.description", ""),
        ("rule.description", "x" * 4097),
        ("agent.id", "008&x=1"),
        ("agent.id", "13"),
        ("agent.id", "123456"),
        ("agent.name", "x" * 300),
        ("agent.name", ""),
    ],
)
async def test_invalid_field_values(machine, field, value):
    before = machine.counts()
    resp = await machine.post(_set(load_alert(SELFTEST), field, value))
    assert resp.status_code == 422
    body = resp.json()
    assert body == {"error": "invalid_request", "fields": [field]}  # names only, no values
    assert machine.counts() == before


async def test_several_failing_fields_are_all_named(machine):
    alert = _set(_set(load_alert(SELFTEST), "rule.level", "high"), "agent.id", "x")
    resp = await machine.post(alert)
    assert resp.status_code == 422
    assert sorted(resp.json()["fields"]) == ["agent.id", "rule.level"]


@pytest.mark.parametrize(
    "body",
    [
        b"{not json",
        b"",
        b'{"id": NaN}',
        b'{"id": Infinity}',
        b'{"id": -Infinity}',
        b"[]",
        b'"string"',
        b"\xff\xfe{}",
        b'{"rule": {"description": "nul \\u0000 byte"}}',
        b'{"x": "\\ud800"}',
        b'{"x": 1e400}',
    ],
)
async def test_body_not_a_storable_json_object(machine, body):
    before = machine.counts()
    resp = await machine.post(body)
    assert resp.status_code == 422
    assert resp.json() == {"error": "invalid_request", "fields": ["body"]}
    assert machine.counts() == before


def _nested(depth: int) -> dict:
    alert = load_alert(SELFTEST)
    node: dict = {}
    alert["deep"] = node
    for _ in range(depth - 2):  # the top-level object is depth 1, "deep" is depth 2
        child: dict = {}
        node["n"] = child
        node = child
    return alert


async def test_depth_limit(machine):
    ok = await machine.post(_nested(64))
    assert ok.status_code == 202
    resp = await machine.post(_nested(65))
    assert resp.status_code == 422
    assert resp.json() == {"error": "invalid_request", "fields": ["body"]}
    deep = b'{"a":' + b"[" * 100_000 + b"]" * 100_000 + b"}"
    assert len(deep) < LIMIT
    resp = await machine.post(deep)
    assert resp.status_code == 422


async def test_oversize_body_is_413(machine):
    alert = load_alert(SELFTEST)
    alert["pad"] = "x" * (300 * 1024)
    before = machine.counts()
    resp = await machine.post(alert)
    assert resp.status_code == 413
    assert resp.json() == {"error": "payload_too_large"}
    assert machine.counts() == before


async def test_exact_limit_is_accepted(machine):
    alert = load_alert(SELFTEST)
    alert["pad"] = ""
    base = len(alert_body(alert))
    alert["pad"] = "x" * (LIMIT - base)
    body = alert_body(alert)
    assert len(body) == LIMIT
    assert (await machine.post(body)).status_code == 202
    alert["pad"] += "x"
    assert (await machine.post(alert_body(alert))).status_code == 413


async def test_declared_length_over_limit_is_413_before_signature(machine):
    """ADV-INT-20: Content-Length 262145 with junk headers still gets 413, not 403."""
    body = b"x" * (LIMIT + 1)
    headers = {"X-Reflex-Key-Id": "k1", "X-Reflex-Timestamp": "1797174610",
               "X-Reflex-Signature": "v1=" + "0" * 64, "Content-Type": "application/json"}
    resp = await machine.client.post("/api/v1/intake/wazuh", content=body, headers=headers)
    assert resp.status_code == 413
    assert machine.ctx.sampler.failures() == {}


async def test_chunked_body_over_limit_is_413_with_capped_read(machine):
    sent = {"bytes": 0}

    async def chunks():
        for _ in range(64):
            sent["bytes"] += 16384
            yield b"x" * 16384

    headers = {"X-Reflex-Key-Id": "k1", "X-Reflex-Timestamp": "1797174610",
               "X-Reflex-Signature": "v1=" + "0" * 64, "Content-Type": "application/json"}
    resp = await machine.client.post("/api/v1/intake/wazuh", content=chunks(), headers=headers)
    assert resp.status_code == 413
    assert "content-length" not in resp.request.headers  # sent chunked
    # The app stops reading after 262,145 bytes; the rest of the stream is never pulled.
    assert sent["bytes"] <= LIMIT + 2 * 16384
    assert machine.counts()["alerts"] == 0


async def test_below_threshold_writes_nothing(machine):
    before = machine.counts()
    resp = await machine.post(load_alert("below_threshold_5710.json"))
    assert resp.status_code == 200
    assert resp.json() == {"ignored": "below_threshold"}
    assert machine.counts() == before


async def test_unparseable_srcip_is_accepted_and_marked(machine):
    alert = load_alert("invalid_srcip_hostname.json")
    resp = await machine.post(alert)
    assert resp.status_code == 202
    ((srcip, raw, invalid),) = machine.query(
        "SELECT srcip, srcip_raw, srcip_invalid FROM reflex.alerts")
    assert (srcip, raw, invalid) == (None, "host.example", True)
    counts = machine.counts()
    assert (counts["runs"], counts["approvals"]) == (0, 0)
    ((payload,),) = machine.query(
        "SELECT payload FROM reflex.ledger WHERE event_type = 'alert_received'")
    assert (payload["srcip"], payload["srcip_invalid"]) == ("", 1)
    ((group_type, ra_key),) = machine.query(
        "SELECT group_key_type, rule_agent_key FROM reflex.incidents")
    assert (group_type, ra_key) == ("rule_agent", "31151|011")


FUZZ_SRCIPS = [
    "host.example",
    "1.1.1.1;id",
    "$(id)",
    "010.0.0.1",
    "1" * 300,
    " 198.51.100.1",
    "198.51.100.1 ",
    "fe80::1%eth0",
    "198.51.100.1/32",
    "",
    12345,
    None,
    ["198.51.100.1"],
    {"ip": "198.51.100.1"},
    True,
]


@pytest.mark.parametrize("value", FUZZ_SRCIPS, ids=[repr(v)[:24] for v in FUZZ_SRCIPS])
async def test_fuzzed_srcip_stored_invalid(machine, value):
    alert = load_alert(SELFTEST)
    alert["data"]["srcip"] = value
    resp = await machine.post(alert)
    assert resp.status_code == 202
    ((srcip, raw, invalid),) = machine.query(
        "SELECT srcip, srcip_raw, srcip_invalid FROM reflex.alerts")
    assert srcip is None and invalid is True
    assert raw == str(value)[:256]
    assert machine.counts()["runs"] == 0


@pytest.mark.parametrize(
    ("value", "stored"),
    [
        ("::ffff:198.51.100.7", "198.51.100.7"),
        ("2001:DB8::1", "2001:db8::1"),
        ("203.0.113.9", "203.0.113.9"),
    ],
)
async def test_valid_srcip_canonical_form(machine, value, stored):
    alert = load_alert(SELFTEST)
    alert["data"]["srcip"] = value
    assert (await machine.post(alert)).status_code == 202
    ((srcip, invalid),) = machine.query("SELECT host(srcip), srcip_invalid FROM reflex.alerts")
    assert (srcip, invalid) == (stored, False)


async def test_absent_srcip(machine):
    resp = await machine.post(load_alert("manager_syscheck_550.json"))
    assert resp.status_code == 202
    ((srcip, raw, invalid),) = machine.query(
        "SELECT srcip, srcip_raw, srcip_invalid FROM reflex.alerts")
    assert (srcip, raw, invalid) == (None, None, False)


async def test_sql_text_is_stored_verbatim(machine):
    """ADV-INT-26: SQL text in free-text fields is data; every table stays intact."""
    payload = "'); DELETE FROM reflex.alerts;-- \" OR 1=1 --"
    alert = load_alert(SELFTEST)
    alert["rule"]["description"] = payload
    alert["agent"]["name"] = payload
    alert["full_log"] = payload
    assert (await machine.post(alert)).status_code == 202
    second = load_alert("sshd_bruteforce_5763.json")
    assert (await machine.post(second)).status_code == 202
    ((desc, name),) = machine.query(
        "SELECT rule_description, agent_name FROM reflex.alerts WHERE rule_id = '101470'")
    assert desc == payload and name == payload
    assert machine.counts()["alerts"] == 2


def test_parse_address_rules():
    assert str(parse_address("198.51.100.1")) == "198.51.100.1"
    assert parse_address("010.0.0.1") is None
    assert parse_address("x" * 65) is None
    assert parse_address("fe80::1%1") is None
    assert parse_srcip(False).invalid is False
    long = parse_srcip(True, "y" * 400)
    assert long.invalid and long.raw == "y" * 256


async def test_responses_never_echo_values(machine):
    marker = "ECHO-MARKER-7f3a"
    alert = _set(load_alert(SELFTEST), "agent.id", marker)
    resp = await machine.post(alert)
    assert resp.status_code == 422
    assert marker not in resp.text
    resp = await machine.post(json.dumps({"x": marker, "y": float("nan")}).encode())
    assert resp.status_code == 422
    assert marker not in resp.text
