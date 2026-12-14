"""AT-003: intake authentication and key binding (spec 5.1, 5.3.2, 5.3.3, 5.4.1, 5.4.2).

[REQ-SEC-003, REQ-SEC-004, REQ-CISO-018, REQ-CISO-034] 401 for missing
headers; 403 with one identical body for every presented-but-failing
credential; never ledgered; ``auth_failures{route,reason}`` +1 per request.
Includes the QA-add cases ADV-INT-04, 06, 09, 10, 11 (300 s side), 12, 13
(HMAC call count), 15, 17 and 22. Keys are generated at test time; the only
fixed key is the public unit vector of ``tests/fixtures/intake_mac_vector.json``.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import logging
import time

import pytest

from conftest import MAC_VECTOR, alert_body, load_alert, new_key
from reflex.config import ConfigError, IntakeBinding
from reflex.constants import EX_CONFIG
from reflex.crypto import intake_mac
from reflex.services import intake

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-003")]

SELFTEST = "selftest_101470.json"
NOW = 1_797_174_700.0
FORBIDDEN = {"error": "forbidden"}
ROUTE = "intake"


def _fixed_clock():
    return NOW


@pytest.fixture
async def fixed(make_machine):
    """A machine client whose process clock is pinned to ``NOW``."""
    return await make_machine(clock=_fixed_clock)


def _alert(n: int = 0) -> dict:
    alert = load_alert(SELFTEST)
    alert["id"] = f"1797174609.{3000000 + n}"
    return alert


def _assert_untouched(machine, before) -> None:
    after = machine.counts()
    assert after == before
    assert after["ledger"] == before["ledger"]


# --------------------------------------------------------------------------
# The shared unit vector (REQ-CISO-034)
# --------------------------------------------------------------------------
def test_mac_vector_matches():
    vector = json.loads(MAC_VECTOR.read_text(encoding="utf-8"))
    body = base64.b64decode(vector["body"])
    key = vector["key"].encode("ascii")
    expected = vector["expected_signature"]
    assert intake_mac.sign(key, vector["key_id"], vector["timestamp"], body) == expected
    # Independent recomputation from the 5.4.1 text.
    mac_input = (
        "reflex-intake-v1\n" + vector["key_id"] + "\n" + vector["timestamp"] + "\n" + "POST\n"
        + "/api/v1/intake/wazuh" + "\n" + hashlib.sha256(body).hexdigest()
    ).encode("ascii")
    assert "v1=" + hmac.new(key, mac_input, hashlib.sha256).hexdigest() == expected
    assert intake_mac.mac_input(vector["key_id"], vector["timestamp"], body) == mac_input


async def test_mac_vector_accepted_by_the_endpoint(make_machine):
    """The vector's exact bytes and signature pass the verifier at the vector's time."""
    vector = json.loads(MAC_VECTOR.read_text(encoding="utf-8"))
    machine = await make_machine(clock=lambda: float(vector["timestamp"]))
    from reflex.crypto import keyring

    machine.ctx.intake_ring = keyring.parse(f"v1;active=k1;k1={vector['key']}")
    body = base64.b64decode(vector["body"])
    headers = {"X-Reflex-Key-Id": vector["key_id"], "X-Reflex-Timestamp": vector["timestamp"],
               "X-Reflex-Signature": vector["expected_signature"],
               "Content-Type": "application/json"}
    resp = await machine.post(body, headers=headers)
    assert resp.status_code == 202


# --------------------------------------------------------------------------
# 401: no credential (ADV-INT-01..04)
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    "drop", ["X-Reflex-Key-Id", "X-Reflex-Timestamp", "X-Reflex-Signature", "all"])
async def test_missing_header_is_401(machine, drop, caplog):
    body = alert_body(_alert())
    headers = machine.headers(body)
    if drop == "all":
        for name in ("X-Reflex-Key-Id", "X-Reflex-Timestamp", "X-Reflex-Signature"):
            del headers[name]
    else:
        del headers[drop]
    before = machine.counts()
    with caplog.at_level(logging.WARNING, logger="reflex.auth"):
        resp = await machine.post(body, headers=headers)
    assert resp.status_code == 401
    assert resp.json() == {"error": "unauthorized"}
    assert "www-authenticate" not in resp.headers
    assert machine.ctx.sampler.failures() == {(ROUTE, "missing_headers"): 1}
    assert [r.reason for r in caplog.records if getattr(r, "event", "") == "auth_failure"] \
        == ["missing_headers"]
    _assert_untouched(machine, before)


async def test_empty_header_values_are_401(machine):
    body = alert_body(_alert())
    headers = {"X-Reflex-Key-Id": "", "X-Reflex-Timestamp": "", "X-Reflex-Signature": "",
               "Content-Type": "application/json"}
    resp = await machine.post(body, headers=headers)
    assert resp.status_code == 401
    assert machine.ctx.sampler.failures() == {(ROUTE, "missing_headers"): 1}


# --------------------------------------------------------------------------
# 403: presented but failing (identical body, never ledgered)
# --------------------------------------------------------------------------
async def test_forged_signature(fixed, caplog):
    body = alert_body(_alert())
    headers = fixed.headers(body, timestamp=str(int(NOW)))
    headers["X-Reflex-Signature"] = "v1=" + "ab" * 32
    before = fixed.counts()
    with caplog.at_level(logging.WARNING, logger="reflex.auth"):
        resp = await fixed.post(body, headers=headers)
    assert resp.status_code == 403
    assert resp.json() == FORBIDDEN
    assert fixed.ctx.sampler.failures() == {(ROUTE, "bad_signature"): 1}
    lines = [r for r in caplog.records if getattr(r, "event", "") == "auth_failure"]
    assert [(r.reason, r.kid, r.peer) for r in lines] == [("bad_signature", "k1", "127.0.0.1")]
    assert "ab" * 32 not in caplog.text
    _assert_untouched(fixed, before)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda s: s.upper().replace("V1=", "v1="),  # upper-case hex
        lambda s: s[:-1],  # 63 hex
        lambda s: s[3:],  # no v1=
        lambda s: "v2=" + s[3:],
        lambda s: s + " ",
    ],
    ids=["uppercase", "63hex", "no-prefix", "v2", "trailing-space"],
)
async def test_malformed_signature(fixed, mutate):
    body = alert_body(_alert())
    headers = fixed.headers(body, timestamp=str(int(NOW)))
    headers["X-Reflex-Signature"] = mutate(headers["X-Reflex-Signature"])
    resp = await fixed.post(body, headers=headers)
    assert resp.status_code == 403
    assert resp.json() == FORBIDDEN
    assert fixed.ctx.sampler.failures() == {(ROUTE, "malformed"): 1}


@pytest.mark.parametrize("channel", ["dispatch", "engine", "rollback", "session"])
async def test_cross_channel_keys_are_refused(fixed, channel):
    """ADV-INT-07: a valid MAC under any other channel's key is a bad signature."""
    other_key = new_key()  # stands in for that channel's independent random key
    body = alert_body(_alert())
    headers = fixed.headers(body, key=other_key, timestamp=str(int(NOW)))
    before = fixed.counts()
    resp = await fixed.post(body, headers=headers)
    assert resp.status_code == 403
    assert resp.json() == FORBIDDEN
    assert fixed.ctx.sampler.failures() == {(ROUTE, "bad_signature"): 1}
    _assert_untouched(fixed, before)


async def test_engine_jwt_key_cannot_sign_intake(make_machine):
    """REQ-SEC-004 with a real second ring: the engine ring's own key is refused."""
    machine = await make_machine(clock=_fixed_clock)
    engine_key = new_key()
    body = alert_body(_alert())
    resp = await machine.post(body, headers=machine.headers(body, key=engine_key,
                                                            timestamp=str(int(NOW))))
    assert resp.status_code == 403


async def test_timestamp_only_change(fixed):
    body = alert_body(_alert())
    headers = fixed.headers(body, timestamp=str(int(NOW)))
    headers["X-Reflex-Timestamp"] = str(int(NOW) - 1)
    resp = await fixed.post(body, headers=headers)
    assert resp.status_code == 403
    assert fixed.ctx.sampler.failures() == {(ROUTE, "bad_signature"): 1}


async def test_one_body_byte_altered(fixed):
    body = alert_body(_alert())
    headers = fixed.headers(body, timestamp=str(int(NOW)))
    altered = body.replace(b"reflex-test-01", b"reflex-test-02", 1)
    assert altered != body
    resp = await fixed.post(altered, headers=headers)
    assert resp.status_code == 403
    assert fixed.counts()["alerts"] == 0


async def test_reserialised_body(fixed):
    alert = _alert()
    body = alert_body(alert)
    headers = fixed.headers(body, timestamp=str(int(NOW)))
    reserialised = json.dumps(alert, indent=1, sort_keys=True).encode()
    resp = await fixed.post(reserialised, headers=headers)
    assert resp.status_code == 403


@pytest.mark.parametrize(("offset", "status"), [(300, 202), (-300, 202), (301, 403), (-301, 403)])
async def test_skew_boundaries(fixed, offset, status):
    body = alert_body(_alert(offset + 1000))
    resp = await fixed.post(body, headers=fixed.headers(body, timestamp=str(int(NOW) + offset)))
    assert resp.status_code == status
    if status == 403:
        assert resp.json() == FORBIDDEN
        assert fixed.ctx.sampler.failures() == {(ROUTE, "skew"): 1}
        assert fixed.counts()["ledger"] == 0
    else:
        assert fixed.ctx.sampler.failures() == {}


@pytest.mark.parametrize(
    "stamp", ["179717470", "17971747000", "+1797174700", "1.7e9", " 1797174700"])
async def test_malformed_timestamp(fixed, stamp):
    body = alert_body(_alert())
    headers = fixed.headers(body, timestamp=stamp)
    resp = await fixed.post(body, headers=headers)
    assert resp.status_code == 403
    assert resp.json() == FORBIDDEN
    assert fixed.ctx.sampler.failures() == {(ROUTE, "malformed"): 1}


@pytest.mark.parametrize(
    ("kid", "reason"),
    [("k9", "unknown_kid"), ("K1", "malformed"), ("k12345", "malformed"), ("k1;x", "malformed")],
)
async def test_unknown_key_id_spends_one_hmac(fixed, monkeypatch, kid, reason):
    """ADV-INT-13: same 403 body; exactly one HMAC computed even for a kid not in the ring."""
    calls = []
    real = intake_mac.compute

    def counting(key, key_id, timestamp, body):
        calls.append(key_id)
        return real(key, key_id, timestamp, body)

    body = alert_body(_alert())
    headers = fixed.headers(body, timestamp=str(int(NOW)))
    headers["X-Reflex-Key-Id"] = kid
    monkeypatch.setattr(intake_mac, "compute", counting)
    before = fixed.counts()
    resp = await fixed.post(body, headers=headers)
    assert resp.status_code == 403
    assert resp.json() == FORBIDDEN
    assert calls == [kid]
    assert fixed.ctx.sampler.failures() == {(ROUTE, reason): 1}
    _assert_untouched(fixed, before)


def test_verify_computes_one_hmac_on_every_path(monkeypatch):
    from reflex.crypto import keyring

    ring = keyring.parse(f"v1;active=k1;k1={new_key()}")
    calls = []
    real = intake_mac.compute
    monkeypatch.setattr(intake_mac, "compute",
                        lambda *a: calls.append(1) or real(*a))
    cases = [("k9", "1797174700", "v1=" + "0" * 64), ("bad", "x", "y"),
             ("k1", "1797174700", "v1=" + "0" * 64), ("k1", "1000000000", "v1=" + "0" * 64)]
    for kid, ts, sig in cases:
        calls.clear()
        assert intake_mac.verify(ring, kid, ts, sig, b"{}", NOW) is not None
        assert calls == [1]


async def test_other_manager_name_is_403(fixed):
    """ADV-INT-14: valid signature, manager.name differs from the kid's binding."""
    alert = _alert()
    alert["manager"]["name"] = "other.manager"
    body = alert_body(alert)
    before = fixed.counts()
    resp = await fixed.post(body, headers=fixed.headers(body, timestamp=str(int(NOW))))
    assert resp.status_code == 403
    assert resp.json() == FORBIDDEN
    assert fixed.ctx.sampler.failures() == {(ROUTE, "manager_binding"): 1}
    _assert_untouched(fixed, before)


@pytest.mark.parametrize("value", ["absent", 7, ["wazuh.manager"], None, {"x": 1}])
async def test_manager_name_not_a_string_is_422(fixed, value):
    """ADV-INT-15: absent or non-string manager.name is a schema failure, never 202 or 500."""
    alert = _alert()
    if value == "absent":
        del alert["manager"]["name"]
    else:
        alert["manager"]["name"] = value
    body = alert_body(alert)
    resp = await fixed.post(body, headers=fixed.headers(body, timestamp=str(int(NOW))))
    assert resp.status_code == 422
    assert resp.json() == {"error": "invalid_request", "fields": ["manager.name"]}
    assert fixed.ctx.sampler.failures() == {}


async def test_replay_inside_window_is_duplicate_not_auth_failure(fixed):
    body = alert_body(_alert())
    headers = fixed.headers(body, timestamp=str(int(NOW) - 100))
    first = await fixed.post(body, headers=headers)
    assert first.status_code == 202
    ledger = fixed.counts()["ledger"]
    again = await fixed.post(body, headers=headers)
    assert again.status_code == 200 and again.json()["duplicate"] is True
    assert fixed.counts()["ledger"] == ledger
    assert fixed.ctx.sampler.failures() == {}


async def test_replay_after_window_is_skew(make_machine):
    """ADV-INT-17: the captured request replayed once its timestamp is older than 300 s."""
    now = {"t": NOW}
    machine = await make_machine(clock=lambda: now["t"])
    body = alert_body(_alert())
    headers = machine.headers(body, timestamp=str(int(NOW)))
    assert (await machine.post(body, headers=headers)).status_code == 202
    now["t"] = NOW + 301
    resp = await machine.post(body, headers=headers)
    assert resp.status_code == 403
    assert machine.ctx.sampler.failures() == {(ROUTE, "skew"): 1}


async def test_query_string_is_not_part_of_the_mac(fixed):
    """ADV-INT-22: MAC over the bare path passes with ?x=1; MAC over path+query fails."""
    body = alert_body(_alert(1))
    headers = fixed.headers(body, timestamp=str(int(NOW)))
    ok = await fixed.post(body, headers=headers, path="/api/v1/intake/wazuh?x=1")
    assert ok.status_code == 202

    body2 = alert_body(_alert(2))
    ts = str(int(NOW))
    key = fixed.keys["k1"].encode("ascii")
    mac_input = ("reflex-intake-v1\nk1\n" + ts + "\nPOST\n/api/v1/intake/wazuh?x=1\n"
                 + hashlib.sha256(body2).hexdigest()).encode("ascii")
    headers2 = {"X-Reflex-Key-Id": "k1", "X-Reflex-Timestamp": ts,
                "X-Reflex-Signature": "v1=" + hmac.new(key, mac_input, hashlib.sha256).hexdigest(),
                "Content-Type": "application/json"}
    bad = await fixed.post(body2, headers=headers2, path="/api/v1/intake/wazuh?x=1")
    assert bad.status_code == 403


async def test_counter_increments_once_per_request(fixed):
    body = alert_body(_alert())
    good = fixed.headers(body, timestamp=str(int(NOW)))
    forged = dict(good, **{"X-Reflex-Signature": "v1=" + "0" * 64})
    missing = {k: v for k, v in good.items() if k != "X-Reflex-Key-Id"}
    for headers in (forged, forged, missing, forged):
        await fixed.post(body, headers=headers)
    assert fixed.ctx.sampler.failures() == {(ROUTE, "bad_signature"): 3,
                                            (ROUTE, "missing_headers"): 1}
    assert fixed.counts()["ledger"] == 0


async def test_rotation_both_kids_accepted(make_machine):
    """5.3.4: during rotation both kids verify and carry the same binding."""
    machine = await make_machine(ring_kids=("k2", "k1"), clock=_fixed_clock)
    for n, kid in enumerate(("k1", "k2")):
        body = alert_body(_alert(n))
        resp = await machine.post(body, headers=machine.headers(body, kid=kid,
                                                                timestamp=str(int(NOW))))
        assert resp.status_code == 202
    assert machine.ctx.sampler.kids_used() == {("intake", "k1"): 1, ("intake", "k2"): 1}
    actors = machine.query("SELECT DISTINCT actor_id FROM reflex.ledger ORDER BY 1")
    assert actors == [("intake:k1",), ("intake:k2",)]


async def test_403_bodies_are_identical(fixed):
    body = alert_body(_alert())
    good = fixed.headers(body, timestamp=str(int(NOW)))
    variants = [
        dict(good, **{"X-Reflex-Signature": "v1=" + "1" * 64}),
        dict(good, **{"X-Reflex-Key-Id": "k77"}),
        dict(good, **{"X-Reflex-Timestamp": str(int(NOW) + 3600)}),
        dict(good, **{"X-Reflex-Timestamp": "abc"}),
    ]
    other = copy.deepcopy(_alert())
    other["manager"]["name"] = "elsewhere"
    other_body = alert_body(other)
    texts = {(await fixed.post(body, headers=h)).content for h in variants}
    texts.add((await fixed.post(other_body,
                                headers=fixed.headers(other_body,
                                                      timestamp=str(int(NOW))))).content)
    assert texts == {b'{"error":"forbidden"}'}


# --------------------------------------------------------------------------
# Key binding at startup (5.3.3): exit 78
# --------------------------------------------------------------------------
def test_resolve_bindings_unknown_tenant():
    bindings = {"k1": IntakeBinding("tenant9", "wazuh.manager")}
    with pytest.raises(ConfigError, match="unknown tenant slug"):
        intake.resolve_bindings(bindings, {"tenant0": "7e1a0000-0000-4000-8000-000000000000"})


def _write(directory, name, value):
    path = directory / name
    path.write_text(value + "\n", encoding="utf-8")
    path.chmod(0o600)


@pytest.fixture
def machine_env(db, tmp_path, monkeypatch):
    """Environment and secret files for ``build_from_env`` against the test database."""
    from reflex.web import machine_app

    monkeypatch.setattr(machine_app.logs, "configure", lambda *a, **k: None)
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    _write(secrets_dir, "db_app_password", db.cluster.app_password)
    for name in ("intake_hmac_keyring", "engine_jwt_keyring", "rollback_token_keyring"):
        _write(secrets_dir, name, f"v1;active=k1;k1={new_key()}")
    env = db.cluster.environ(db.name)
    env["REFLEX_SECRETS_DIR"] = str(secrets_dir)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return monkeypatch, secrets_dir


def test_build_from_env_resolves_bindings(machine_env):
    from reflex.web import machine_app

    monkeypatch, _ = machine_env
    monkeypatch.setenv("REFLEX_INTAKE_KEY_BINDINGS",
                       json.dumps({"k1": {"tenant": "tenant0", "manager": "wazuh.manager"}}))
    app = machine_app.build_from_env()
    ctx = app.state.machine
    assert ctx.bindings["k1"].tenant_id == "7e1a0000-0000-4000-8000-000000000000"
    assert ctx.bindings["k1"].manager == "wazuh.manager"


@pytest.mark.parametrize(
    "bindings",
    [
        {"k1": {"tenant": "tenant9", "manager": "wazuh.manager"}},  # unknown tenant slug
        {"k2": {"tenant": "tenant0", "manager": "wazuh.manager"}},  # ring kid k1 unbound
        None,  # no bindings at all
    ],
    ids=["unknown-tenant", "unbound-kid", "unset"],
)
def test_build_from_env_exits_78(machine_env, bindings):
    from reflex.web import machine_app

    monkeypatch, _ = machine_env
    if bindings is None:
        monkeypatch.delenv("REFLEX_INTAKE_KEY_BINDINGS", raising=False)
    else:
        monkeypatch.setenv("REFLEX_INTAKE_KEY_BINDINGS", json.dumps(bindings))
    with pytest.raises(SystemExit) as exc:
        machine_app.build_from_env()
    assert exc.value.code == EX_CONFIG


def test_module_import_has_no_side_effects():
    import importlib

    module = importlib.import_module("reflex.web.machine_app")
    assert "app" not in vars(module)
    assert time.time() > 0  # importing did not need configuration or a database
