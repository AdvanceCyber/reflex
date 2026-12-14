"""The P1 manifest (spec 3.6) and the action snapshot (3.2, REQ-CISO-003)."""

from __future__ import annotations

import copy
import hashlib
import json
import uuid

import pytest
import rfc8785

from conftest import ROOT
from reflex.domain import action, manifest

SEED = ROOT / "seeds" / "playbook-p1-v1.json"
PV = "5b0e4c3a-0000-4000-8000-000000000001"


def _seed() -> dict:
    return json.loads(SEED.read_text(encoding="utf-8"))


def test_seed_manifest_loads():
    m = manifest.load(SEED)
    assert (m.key, m.version, m.min_level, m.approval_tier) == ("P1", 1, 10, "one_tap")
    assert (m.approval_timeout_s, m.cooldown_s) == (900, 900)
    assert (m.act_webhook, m.rollback_webhook) == ("/webhook/reflex-p1-act",
                                                   "/webhook/reflex-p1-rollback")
    assert (m.block_duration_min_s, m.block_duration_max_s, m.block_duration_default_s) \
        == (60, 86400, 3600)
    assert manifest.load(json.dumps(_seed())) == manifest.load(_seed())


def _mutated(path: tuple, value) -> dict:
    doc = copy.deepcopy(_seed())
    target = doc
    for key in path[:-1]:
        target = target[key]
    if value is KeyError:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return doc


@pytest.mark.parametrize("path, value", [
    (("extra",), 1),
    (("cooldown_s",), KeyError),
    (("key",), "p1"),
    (("trigger", "requires"), "agent"),
    (("trigger", "min_level"), 17),
    (("approval_tier",), "two_person"),
    (("approval_timeout_s",), 59),
    (("approval_timeout_s",), True),
    (("cooldown_s",), 86401),
    (("engine",), "shuffle"),
    (("act_webhook",), "https://evil.example/webhook/reflex-p1-act"),
    (("rollback_webhook",), "/webhook/other"),
    (("params_schema", "block_duration_s", "minimum"), 30),
    (("params_schema", "block_duration_s", "default"), 100000),
    (("params_schema", "trigger_rule_ids", "minItems"), KeyError),
    (("params_schema", "target_agent_ids", "items", "pattern"), ".*"),
    (("params_schema", "extra"), {}),
])
def test_manifest_deviations_are_rejected(path, value):
    with pytest.raises(manifest.ManifestError):
        manifest.load(_mutated(path, value))


def test_manifest_rejects_non_objects():
    for bad in ("[]", "not json", 7):
        with pytest.raises(manifest.ManifestError):
            manifest.load(bad)


def test_snapshot_has_exactly_the_five_keys_and_a_jcs_digest():
    snap = action.build("::ffff:45.77.10.1", "013", "reflex-test-01", 3600, uuid.UUID(PV))
    assert snap == {"srcip": "45.77.10.1", "agent_id": "013", "agent_name": "reflex-test-01",
                    "block_duration_s": 3600, "playbook_version_id": PV}
    assert set(snap) == action.ACTION_KEYS and action.is_complete(snap)
    assert action.digest(snap) == hashlib.sha256(rfc8785.dumps(snap)).digest()
    reordered = dict(reversed(list(snap.items())))
    assert action.digest(reordered) == action.digest(snap)
    assert action.digest(dict(snap, block_duration_s=3601)) != action.digest(snap)


@pytest.mark.parametrize("args", [
    ("45.77.10.1", "13", "n", 3600, PV),
    ("45.77.10.1", "013", "", 3600, PV),
    ("45.77.10.1", "013", "x" * 257, 3600, PV),
    ("45.77.10.1", "013", "n", 59, PV),
    ("45.77.10.1", "013", "n", True, PV),
    ("45.77.10.1", "013", "n", 3600, "not-a-uuid"),
    ("host.example", "013", "n", 3600, PV),
])
def test_snapshot_rejects_bad_values(args):
    with pytest.raises(ValueError):
        action.build(*args)


def test_incomplete_snapshot_is_detected():
    snap = action.build("45.77.10.1", "013", "reflex-test-01", 3600, PV)
    assert not action.is_complete({k: v for k, v in snap.items() if k != "agent_name"})
    assert not action.is_complete(dict(snap, extra=1))
    assert not action.is_complete(None)
