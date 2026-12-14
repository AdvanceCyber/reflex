"""Watchdog button callback data: grammar, length and HMAC binding (erratum E-04)."""

from __future__ import annotations

import pytest

from reflex.crypto.keyring import parse as parse_ring
from reflex.watchdog import tokens
from watchdog_support import CHAT_ID, make_ring


def test_build_parse_verify_round_trip():
    ring = make_ring()
    ref = tokens.new_alert_ref()
    for action in ("recheck", "snooze"):
        data = tokens.build(ring, action, ref, CHAT_ID)
        assert data.startswith("wd1:") and len(data.encode()) <= 64
        parsed = tokens.parse(data)
        assert parsed is not None and parsed.action == action and parsed.alert_ref == ref
        assert parsed.kid == "k1"
        assert tokens.verify(ring, parsed, CHAT_ID)


def test_alert_refs_are_random_and_16_chars():
    refs = {tokens.new_alert_ref() for _ in range(200)}
    assert len(refs) == 200 and all(tokens.ALERT_REF_RE.fullmatch(r) for r in refs)


def test_bound_to_the_approval_chat():
    ring = make_ring()
    parsed = tokens.parse(tokens.build(ring, "recheck", tokens.new_alert_ref(), CHAT_ID))
    assert not tokens.verify(ring, parsed, CHAT_ID + 1)


def test_tampered_fields_fail():
    ring = make_ring()
    ref = tokens.new_alert_ref()
    data = tokens.build(ring, "snooze", ref, CHAT_ID)
    other_ref = tokens.new_alert_ref()
    swapped_action = "wd1:r" + data[5:]
    swapped_ref = data.replace(ref, other_ref)
    flipped_mac = data[:-1] + ("A" if data[-1] != "A" else "B")
    for forged in (swapped_action, swapped_ref, flipped_mac):
        parsed = tokens.parse(forged)
        assert parsed is not None
        assert not tokens.verify(ring, parsed, CHAT_ID), forged


def test_wrong_key_and_unknown_kid_fail():
    ring = make_ring()
    data = tokens.build(ring, "recheck", tokens.new_alert_ref(), CHAT_ID)
    assert not tokens.verify(make_ring(), tokens.parse(data), CHAT_ID)
    assert not tokens.verify(make_ring("k2"), tokens.parse(data), CHAT_ID)


def test_rotation_old_entry_still_verifies_while_listed():
    old = make_ring("k1")
    data = tokens.build(old, "recheck", tokens.new_alert_ref(), CHAT_ID)
    # A rotated ring (11.5) that keeps k1 and makes k2 active.
    key1 = old.get("k1").decode()
    rotated = parse_ring(f"v1;active=k2;k2={'B' * 43};k1={key1}")
    assert tokens.verify(rotated, tokens.parse(data), CHAT_ID)
    fresh = tokens.build(rotated, "snooze", tokens.new_alert_ref(), CHAT_ID)
    assert tokens.parse(fresh).kid == "k2"
    dropped = parse_ring(f"v1;active=k2;k2={'B' * 43}")
    assert not tokens.verify(dropped, tokens.parse(data), CHAT_ID)


@pytest.mark.parametrize("data", [
    None, 17, "", "rfx:a:AAAAAAAAAAAAAAAAAAAAAA", "wd1:",
    "wd1:x:AbCdEfGhIjKlMnOp:k1:AAAAAAAAAAAAAAAA",
    "wd1:r:short:k1:AAAAAAAAAAAAAAAA", "wd1:r:AbCdEfGhIjKlMnOp:key1:AAAAAAAAAAAAAAAA",
    "wd1:r:AbCdEfGhIjKlMnOp:k1:AAAA", "wd1:r:AbCdEfGhIjKlMnOp:k1:AAAAAAAAAAAAAAAA:extra",
])
def test_malformed_data_does_not_parse(data):
    assert tokens.parse(data) is None


def test_namespace_check():
    assert tokens.is_watchdog("wd1:anything")
    assert not tokens.is_watchdog("rfx:a:AAAAAAAAAAAAAAAAAAAAAA")
    assert not tokens.is_watchdog(None)


def test_build_refuses_bad_inputs():
    ring = make_ring()
    with pytest.raises(ValueError):
        tokens.build(ring, "approve", tokens.new_alert_ref(), CHAT_ID)
    with pytest.raises(ValueError):
        tokens.build(ring, "recheck", "short", CHAT_ID)


def test_subkey_is_separated_from_the_ring_key():
    ring = make_ring()
    assert tokens.subkey(ring.active_key) != ring.active_key
    assert len(tokens.subkey(ring.active_key)) == 32
