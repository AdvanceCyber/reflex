"""AT-011: canonical form, hash chain, genesis, float rejection, event schema (spec 3.7, 3.8).

[REQ-LED-001, REQ-LED-005]. Known vectors (``vectors.json``, expected values
from the independent ``independent_jcs.py``), the RFC 8785 sorting, primitive
and Appendix B number samples run straight through ``rfc8785.dumps()``, the
32-zero-byte genesis ``prev_hash``, float rejection, and a schema-validated
append of every event type against a migrated database.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
import struct
import subprocess
from pathlib import Path

import independent_jcs
import pytest
import rfc8785
import samples

from conftest import GENESIS_HASH
from reflex.constants import LEDGER_EVENTS, TENANT_ZERO_ID
from reflex.ledger import canonical as C
from reflex.ledger.append import append_events
from reflex.ledger.events import Event, LedgerEventError, prepare
from reflex.ledger.verify import verify_chain

pytestmark = pytest.mark.at("AT-011")

VECTORS = json.loads((Path(__file__).with_name("vectors.json")).read_text(encoding="utf-8"))
VALID = [v for v in VECTORS["vectors"] if not v.get("reject")]
REJECT = [v for v in VECTORS["vectors"] if v.get("reject")]


# --------------------------------------------------------------------------
# Known vectors
# --------------------------------------------------------------------------
@pytest.mark.parametrize("vec", VALID, ids=lambda v: v["name"])
def test_known_vectors(vec):
    obj = vec["object"]
    canonical = C.canonicalise(obj)
    assert canonical == vec["expected_canonical"]
    assert independent_jcs.serialise(obj) == vec["expected_canonical"]
    assert C.entry_hash(bytes.fromhex(obj["prev_hash"]), canonical).hex() == vec["expected_hash"]


@pytest.mark.parametrize("vec", VALID, ids=lambda v: v["name"])
def test_canonical_object_rebuilds_the_vector(vec):
    obj = vec["object"]
    rebuilt = C.canonical_object(
        seq=obj["seq"], prev_hash=bytes.fromhex(obj["prev_hash"]),
        occurred_at=obj["occurred_at"], tenant_id=obj["tenant_id"],
        event_type=obj["event_type"], actor_type=obj["actor"]["type"],
        actor_id=obj["actor"]["id"], subject=obj["subject"], payload=obj["payload"],
    )
    assert rebuilt == obj


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not on PATH")
@pytest.mark.parametrize("vec", VALID, ids=lambda v: v["name"])
def test_vector_hashes_match_openssl(vec, tmp_path):
    data = bytes.fromhex(vec["object"]["prev_hash"]) + vec["expected_canonical"].encode("utf-8")
    path = tmp_path / "entry.bin"
    path.write_bytes(data)
    out = subprocess.run(["openssl", "dgst", "-sha256", "-r", str(path)],
                         check=True, capture_output=True, text=True).stdout
    assert out.split()[0] == vec["expected_hash"]


def test_second_vector_chains_to_genesis():
    genesis, second = VALID[0], VALID[1]
    assert genesis["object"]["prev_hash"] == "00" * 32
    assert second["object"]["prev_hash"] == genesis["expected_hash"]


@pytest.mark.parametrize("vec", REJECT, ids=lambda v: v["name"])
def test_rejected_vectors(vec):
    with pytest.raises(C.CanonicalError):
        C.canonicalise(vec["object"])
    with pytest.raises(independent_jcs.Unsupported):
        independent_jcs.serialise(vec["object"])


# --------------------------------------------------------------------------
# RFC 8785 samples straight through rfc8785.dumps()
# --------------------------------------------------------------------------
def test_rfc8785_sorting_sample():
    # RFC 8785 section 3.2.3.
    data = {"€": "Euro Sign", "\r": "Carriage Return",
            "דּ": "Hebrew Letter Dalet With Dagesh", "1": "One",
            "\U0001f600": "Emoji: Grinning Face", "\u0080": "Control",
            "ö": "Latin Small Letter O With Diaeresis"}
    order = list(json.loads(rfc8785.dumps(data)).values())
    assert order == ["Carriage Return", "One", "Control", "Latin Small Letter O With Diaeresis",
                     "Euro Sign", "Emoji: Grinning Face", "Hebrew Letter Dalet With Dagesh"]
    assert independent_jcs.serialise(data) == rfc8785.dumps(data).decode("utf-8")


def test_rfc8785_primitive_sample():
    # RFC 8785 sections 3.2.2 and 3.2.3.
    data = json.loads('{"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, '
                      '0.000000000000000000000000001], "string": '
                      '"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/", '
                      '"literals": [null, true, false]}')
    expected = ('{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,'
                '1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}')
    assert rfc8785.dumps(data).decode("utf-8") == expected


APPENDIX_B = [
    ("0000000000000000", "0"), ("8000000000000000", "0"), ("0000000000000001", "5e-324"),
    ("8000000000000001", "-5e-324"), ("7fefffffffffffff", "1.7976931348623157e+308"),
    ("ffefffffffffffff", "-1.7976931348623157e+308"), ("4340000000000000", "9007199254740992"),
    ("c340000000000000", "-9007199254740992"), ("4430000000000000", "295147905179352830000"),
    ("44b52d02c7e14af5", "9.999999999999997e+22"), ("44b52d02c7e14af6", "1e+23"),
    ("44b52d02c7e14af7", "1.0000000000000001e+23"), ("444b1ae4d6e2ef4e", "999999999999999700000"),
    ("444b1ae4d6e2ef4f", "999999999999999900000"), ("444b1ae4d6e2ef50", "1e+21"),
    ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"), ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("41b3de4355555553", "333333333.3333332"), ("41b3de4355555554", "333333333.33333325"),
    ("41b3de4355555555", "333333333.3333333"), ("41b3de4355555556", "333333333.3333334"),
    ("41b3de4355555557", "333333333.33333343"),
    ("becbf647612f3696", "-0.0000033333333333333333"),
    ("43143ff3c1cb0959", "1424953923781206.2"),
]


@pytest.mark.parametrize(("ieee", "expected"), APPENDIX_B)
def test_rfc8785_appendix_b_numbers(ieee, expected):
    value = struct.unpack(">d", bytes.fromhex(ieee))[0]
    assert rfc8785.dumps(value).decode("ascii") == expected


@pytest.mark.parametrize("ieee", ["7fffffffffffffff", "7ff0000000000000"])
def test_rfc8785_appendix_b_out_of_range(ieee):
    with pytest.raises(rfc8785.CanonicalizationError):
        rfc8785.dumps(struct.unpack(">d", bytes.fromhex(ieee))[0])


# --------------------------------------------------------------------------
# Value rules (spec 3.7)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("bad", [1.0, 0.5, float("nan"), None, {"x": 1}, b"x", {1, 2}])
def test_payload_rejects_non_string_non_integer(bad):
    with pytest.raises(C.CanonicalError):
        C.payload_value(bad)


@pytest.mark.parametrize("n", [2**53, -(2**53)])
def test_payload_rejects_integers_beyond_2_53(n):
    with pytest.raises(C.CanonicalError):
        C.payload_value(n)


def test_payload_conversions():
    import ipaddress
    import uuid

    when = dt.datetime(2026, 12, 13, 10, 41, 7, 123456, tzinfo=dt.timezone(dt.timedelta(hours=1)))
    assert C.payload_value(True) == 1 and C.payload_value(False) == 0
    assert C.payload_value(["013", "014"]) == "013,014"
    assert C.payload_value(uuid.UUID("7E1A0000-0000-4000-8000-000000000000")) == TENANT_ZERO_ID
    assert C.payload_value(ipaddress.ip_address("2001:DB8::0:1")) == "2001:db8::1"
    assert C.ip_text("::ffff:203.0.113.10") == str(ipaddress.ip_address("::ffff:203.0.113.10"))
    assert C.payload_value(when) == "2026-12-13T09:41:07.123456Z"
    assert C.payload_value(2**53 - 1) == 2**53 - 1


def test_long_strings_are_truncated_with_ellipsis():
    out = C.payload_value("x" * 600)
    assert len(out) == C.MAX_STRING_CHARS and out.endswith("…")
    assert C.payload_value("y" * 512) == "y" * 512


@pytest.mark.parametrize("bad", ["a\x00b", "lone \ud800 surrogate"])
def test_strings_postgres_cannot_store_are_refused(bad):
    with pytest.raises(C.CanonicalError):
        C.payload_value(bad)


def test_naive_timestamps_are_refused():
    with pytest.raises(C.CanonicalError):
        C.format_timestamp(dt.datetime(2026, 12, 13, 9, 41, 7))


def test_subject_drops_none_and_refuses_unknown_keys():
    assert C.normalise_subject({"run_id": None, "alert_id": TENANT_ZERO_ID.upper()}) == {
        "alert_id": TENANT_ZERO_ID}
    with pytest.raises(C.CanonicalError):
        C.normalise_subject({"nonce": TENANT_ZERO_ID})


def test_hash_is_sha256_of_prev_bytes_and_canonical():
    text = '{"a":"é"}'
    assert C.entry_hash(GENESIS_HASH, text) == hashlib.sha256(
        bytes(32) + text.encode("utf-8")).digest()


# --------------------------------------------------------------------------
# Event schema (spec 3.8, REQ-LED-005)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("event_type", LEDGER_EVENTS)
def test_every_event_sample_passes_the_schema(event_type):
    prepared = prepare(samples.event(event_type))
    assert prepared.event_type == event_type


@pytest.mark.parametrize("event_type", LEDGER_EVENTS)
def test_missing_and_extra_payload_fields_are_refused(event_type):
    subject, payload = samples.sample(event_type)
    first = sorted(payload)[0]
    missing = {k: v for k, v in payload.items() if k != first}
    with pytest.raises(LedgerEventError):
        prepare(Event(event_type, TENANT_ZERO_ID, "cli", "cli:test", subject, missing))
    with pytest.raises(LedgerEventError):
        prepare(Event(event_type, TENANT_ZERO_ID, "cli", "cli:test", subject,
                      {**payload, "extra": "x"}))


def test_float_payload_is_refused_before_the_schema():
    subject, payload = samples.sample("incident_closed")
    payload["alert_count"] = 3.0
    with pytest.raises(LedgerEventError, match="float"):
        prepare(Event("incident_closed", TENANT_ZERO_ID, "system", "system:x", subject, payload))


def test_wrong_type_unknown_reason_and_subject_key_are_refused():
    subject, payload = samples.sample("proposal_skipped")
    with pytest.raises(LedgerEventError):
        prepare(Event("proposal_skipped", TENANT_ZERO_ID, "system", "system:x", subject,
                      {**payload, "reason": "not_a_reason"}))
    with pytest.raises(LedgerEventError):
        prepare(Event("proposal_skipped", TENANT_ZERO_ID, "system", "system:x",
                      {**subject, "run_id": TENANT_ZERO_ID}, payload))
    subject, payload = samples.sample("incident_closed")
    with pytest.raises(LedgerEventError):
        prepare(Event("incident_closed", TENANT_ZERO_ID, "system", "system:x", subject,
                      {**payload, "alert_count": "3"}))
    with pytest.raises(LedgerEventError):
        prepare(Event("no_such_event", TENANT_ZERO_ID, "system", "system:x", {}, {}))
    with pytest.raises(LedgerEventError):
        prepare(Event("config_changed", TENANT_ZERO_ID, "robot", "x", {}, {}))


# --------------------------------------------------------------------------
# Chain in the database: genesis, link, every event type
# --------------------------------------------------------------------------
def test_append_every_event_type_builds_a_valid_chain(db):
    with db.connect("app") as conn, conn.transaction():
        result = append_events(conn, [samples.event(name) for name in LEDGER_EVENTS])
    entries = result.entries
    assert [e.seq for e in entries] == list(range(1, len(LEDGER_EVENTS) + 1))
    assert entries[0].prev_hash == GENESIS_HASH
    for before, after in zip(entries, entries[1:], strict=False):
        assert after.prev_hash == before.hash
    with db.connect("super") as conn:
        rows = conn.execute(
            "SELECT seq, canonical, prev_hash, hash, event_type FROM reflex.ledger ORDER BY seq"
        ).fetchall()
        head = conn.execute("SELECT seq, hash FROM reflex.ledger_head").fetchone()
    prev = bytes(32)
    for (seq, canonical, prev_hash, digest, event_type), entry in zip(rows, entries, strict=True):
        assert bytes(prev_hash) == prev
        assert hashlib.sha256(prev + canonical.encode("utf-8")).digest() == bytes(digest)
        assert independent_jcs.serialise(json.loads(canonical)) == canonical
        assert (seq, event_type, canonical) == (entry.seq, entry.event_type, entry.canonical)
        prev = bytes(digest)
    assert (head[0], bytes(head[1])) == result.head
    with db.connect("app") as conn:
        assert verify_chain(conn).ok
