"""Clock sanity in the scheduler tick (spec 10.5; QA 6.3 CK-02 to CK-06, CK-09 at L level)
[REQ-CISO-033, REQ-SEC-014].

Database time is the frozen ``reflex.test_now`` GUC (``clock_timestamp()`` in
production); the monotonic clock is injected. AT-088 runs the same path with
libfaketime on the scratch stack (WP-21).
"""

from __future__ import annotations

import datetime as dt

import pytest

from reflex.services.clock import ClockSanity, classify_skew
from reflex.worker.scheduler import step_clock_sanity

pytestmark = pytest.mark.anyio

T0 = dt.datetime(2026, 12, 13, 10, 0, 0, tzinfo=dt.UTC)


async def _observe(worker, db_offset_s: float, mono: float) -> None:
    await worker.freeze(T0 + dt.timedelta(seconds=db_offset_s))
    worker.mono.now = mono
    await step_clock_sanity(worker.ctx)


def _clock_changes(worker) -> list[tuple]:
    return [e for e in worker.events("config_changed") if e[3] == "system:clock"]


@pytest.mark.parametrize(("skew", "kind"), [
    (-5.0, None), (-5.1, "backward"), (120.0, None), (120.1, "forward"), (0.0, None),
])
def test_boundaries_ck04(skew, kind):
    assert classify_skew(skew) == kind


def test_first_observation_compares_nothing_ck05():
    sanity = ClockSanity("boot-a")
    assert sanity.observe(T0, 10.0) is None
    assert sanity.observe(T0 + dt.timedelta(seconds=5), 15.0) == 0.0


async def test_backward_step_engages_the_kill_switch_ck02(worker):
    worker.set_setting("dispatch_enabled", True)
    await _observe(worker, 0, 1000.0)
    await _observe(worker, 5, 1005.0)
    assert _clock_changes(worker) == []
    await _observe(worker, -20, 1010.0)  # d_db = -25 s, d_mono = 5 s: skew -30 s
    assert worker.setting("dispatch_enabled") is False
    (change,) = _clock_changes(worker)
    assert change[2] == "system"
    assert change[5] == {"setting": "dispatch_enabled", "old": "true", "new": "false",
                         "note": "clock step -30 s"}
    assert worker.notices() == [
        "Reflex notice: clock step of -30 s detected. Act kill switch engaged."]
    assert worker.setting("clock_last") == {"db": "2026-12-13T09:59:40.000000Z",
                                            "mono_boot_id": worker.ctx.boot_id}


async def test_forward_step_and_boundaries_in_the_tick_ck03_ck04(worker):
    worker.set_setting("dispatch_enabled", True)
    await _observe(worker, 0, 1000.0)
    await _observe(worker, 125, 1005.0)  # skew exactly +120 s: no step
    await _observe(worker, 125, 1010.0)  # skew exactly -5 s: no step
    assert _clock_changes(worker) == [] and worker.setting("dispatch_enabled") is True
    await _observe(worker, 425, 1015.0)  # +300 s step
    assert worker.setting("dispatch_enabled") is False
    (change,) = _clock_changes(worker)
    assert change[5]["note"] == "clock step +295 s"


async def test_step_with_the_switch_already_off_writes_nothing_ck06(worker):
    assert worker.setting("dispatch_enabled") is False
    await _observe(worker, 0, 1000.0)
    await _observe(worker, -60, 1005.0)
    assert _clock_changes(worker) == []
    assert worker.notices() == []


async def test_new_process_takes_a_fresh_baseline_ck05(make_worker):
    first = await make_worker()
    first.set_setting("dispatch_enabled", True)
    await _observe(first, 0, 1000.0)
    # A restarted process: hours later in database time, a new monotonic origin.
    second = await make_worker()
    await _observe(second, 6 * 3600, 3.0)
    await _observe(second, 6 * 3600 + 5, 8.0)
    assert _clock_changes(second) == []
    assert second.setting("dispatch_enabled") is True
    assert second.setting("clock_last")["mono_boot_id"] == second.ctx.boot_id


async def test_switch_stays_off_until_an_operator_enables_it_ck09(worker):
    worker.set_setting("dispatch_enabled", True)
    await _observe(worker, 0, 1000.0)
    await _observe(worker, -30, 1005.0)
    for i in range(1, 4):
        await _observe(worker, -30 + 5 * i, 1005.0 + 5 * i)
    assert worker.setting("dispatch_enabled") is False
    assert len(_clock_changes(worker)) == 1
