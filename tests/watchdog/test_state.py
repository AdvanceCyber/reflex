"""Watchdog state machine, rate limit, snooze expiry and the state file (erratum E-04)."""

from __future__ import annotations

import json
import os
import stat

from reflex.watchdog import state
from reflex.watchdog.state import ALERTED, FAILING, OK, CheckState, Policy

POLICY = Policy(alert_after=2, realert_s=1800, snooze_s=3600)
T0 = 1_800_000_000.0


def _alerted(now: float = T0, delivered: bool = True) -> CheckState:
    cs, _ = state.observe(CheckState(), False, "down", now, POLICY)
    cs, d = state.observe(cs, False, "down", now + 60, POLICY)
    assert d.action == "alert" and d.kind == "alert"
    return state.alert_sent(cs, "AbCdEfGhIjKlMnOp", now + 60, delivered)


def test_first_failure_is_failing_and_silent():
    cs, d = state.observe(CheckState(), False, "boom", T0, POLICY)
    assert cs.status == FAILING and cs.failures == 1 and cs.first_failed_at == T0
    assert d.action == "none"


def test_alert_after_n_consecutive_failures():
    cs = _alerted()
    assert cs.status == ALERTED and cs.failures == 2 and cs.last_alert_at == T0 + 60
    assert cs.first_failed_at == T0 and cs.last_detail == "down"


def test_alert_after_one_when_configured():
    cs, d = state.observe(CheckState(), False, "x", T0, Policy(1, 1800, 3600))
    assert cs.status == ALERTED and d.kind == "alert"


def test_pass_while_failing_returns_to_ok_without_a_message():
    cs, _ = state.observe(CheckState(), False, "x", T0, POLICY)
    cs, d = state.observe(cs, True, "", T0 + 60, POLICY)
    assert cs == CheckState() and d.action == "none"


def test_pass_while_alerted_resolves():
    cs, d = state.observe(_alerted(), True, "", T0 + 120, POLICY)
    assert cs == CheckState() and d.action == "resolved" and d.how == "auto"


def test_rate_limit_repeats_at_most_every_30_minutes():
    cs = _alerted()
    sent = T0 + 60
    for minute in range(2, 30):
        cs, d = state.observe(cs, False, "down", sent + minute * 60 - 60, POLICY)
        assert d.action == "none", minute
    cs, d = state.observe(cs, False, "down", sent + 1800, POLICY)
    assert d.action == "alert" and d.kind == "realert"
    cs = state.alert_sent(cs, "ZZZZZZZZZZZZZZZZ", sent + 1800, True)
    cs, d = state.observe(cs, False, "down", sent + 1860, POLICY)
    assert d.action == "none"


def test_undelivered_alert_is_retried_next_run():
    cs = _alerted(delivered=False)
    assert cs.undelivered and cs.last_alert_at is None
    cs, d = state.observe(cs, False, "down", T0 + 120, POLICY)
    assert d.action == "alert"
    cs = state.alert_sent(cs, "ZZZZZZZZZZZZZZZZ", T0 + 120, True)
    assert not cs.undelivered and cs.last_alert_at == T0 + 120


def test_snooze_suppresses_until_expiry_then_alerts_at_once():
    cs, ok = state.snooze(_alerted(), T0 + 3600)
    assert ok and cs.snoozed_until == T0 + 3600
    for t in (T0 + 1800 + 60, T0 + 3599):  # beyond the 30 min repeat: still quiet
        cs, d = state.observe(cs, False, "down", t, POLICY)
        assert d.action == "none"
    cs, d = state.observe(cs, False, "down", T0 + 3600, POLICY)
    assert d.action == "alert" and d.kind == "snooze_expired" and cs.snoozed_until is None


def test_snooze_needs_an_alerted_check():
    cs, ok = state.snooze(CheckState(), T0 + 3600)
    assert not ok and cs == CheckState()


def test_recovery_while_snoozed_resolves_and_clears_the_snooze():
    cs, _ = state.snooze(_alerted(), T0 + 3600)
    cs, d = state.observe(cs, True, "", T0 + 600, POLICY)
    assert d.action == "resolved" and cs.snoozed_until is None


def test_recheck_resolves_only_when_the_check_passes():
    cs, d = state.recheck(_alerted(), True, "", T0 + 300)
    assert d.action == "resolved" and d.how == "recheck" and cs.status == OK


def test_recheck_failure_realerts_immediately_despite_the_rate_limit():
    cs, _ = state.snooze(_alerted(), T0 + 3600)
    cs, d = state.recheck(cs, False, "still down", T0 + 120)
    assert d.action == "alert" and d.kind == "recheck_failed"
    assert cs.status == ALERTED and cs.snoozed_until is None and cs.last_detail == "still down"


def test_recheck_of_a_healthy_check_is_an_information_reply():
    cs, d = state.recheck(CheckState(), True, "", T0)
    assert d.action == "passed" and cs.status == OK


def test_state_file_round_trip_is_atomic_and_private(tmp_path):
    st = state.WatchdogState(request_cursor=41, last_run_at=T0)
    st.checks["compose-db"] = _alerted()
    st.remember_alert("AbCdEfGhIjKlMnOp", ["compose-db"], T0)
    path = tmp_path / "state.json"
    state.save_state(path, st)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["state.json"]  # no temp file left
    loaded, note = state.load_state(path, T0)
    assert note is None
    assert loaded.checks["compose-db"] == st.checks["compose-db"]
    assert loaded.request_cursor == 41 and loaded.alerts["AbCdEfGhIjKlMnOp"]["checks"] == [
        "compose-db"]


def test_corrupt_state_file_is_moved_aside_not_overwritten(tmp_path):
    path = tmp_path / "state.json"
    path.write_text("{not json", encoding="utf-8")
    loaded, note = state.load_state(path, T0)
    assert loaded.checks == {} and "moved to" in note
    aside = tmp_path / f"state.json.corrupt-{int(T0)}"
    assert aside.read_text(encoding="utf-8") == "{not json" and not path.exists()


def test_missing_state_file_is_a_fresh_state(tmp_path):
    loaded, note = state.load_state(tmp_path / "state.json", T0)
    assert note is None and loaded.request_cursor is None


def test_unknown_status_in_a_file_resets_that_check(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"version": 1, "checks": {"x": {"status": "weird"}},
                                "alerts": {}}), encoding="utf-8")
    loaded, _ = state.load_state(path, T0)
    assert loaded.checks["x"] == CheckState()


def test_prune_forgets_old_alert_refs_but_keeps_live_ones():
    st = state.WatchdogState()
    st.checks["a"] = state.alert_sent(_alerted(), "LiveLiveLiveLive", T0, True)
    st.remember_alert("LiveLiveLiveLive", ["a"], T0 - 30 * 86400)
    st.remember_alert("OldOldOldOldOldO", ["b"], T0 - 8 * 86400)
    st.remember_alert("NewNewNewNewNewN", ["c"], T0 - 3600)
    st.prune(T0)
    assert set(st.alerts) == {"LiveLiveLiveLive", "NewNewNewNewNewN"}
