"""AT-062: ``reflex telegram disable`` stops polling within one long-poll and is ledgered
(spec 6.3 step 1, 6.7, 12.8; A-25) [REQ-OPS-007].

The production bound is one 30 s long-poll plus the 5 s disabled sleep (35 s). The
running poller here uses the same loop with a 1 s long-poll and a 0.2 s sleep, so
the scaled bound is 1.2 s; the production constants are asserted separately.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from reflex.telegram import poller as poller_mod
from telegram_support import build

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-062")]

LONG_POLL_S = 1
DISABLED_SLEEP_S = 0.2
MARGIN_S = 0.5


def test_production_bound_is_35_s():
    assert poller_mod.POLL_TIMEOUT_S + poller_mod.DISABLED_SLEEP_S == 35


async def test_disable_stops_get_updates_and_writes_config_changed(make_machine, make_worker,
                                                                   cli):
    tg = await build(make_machine, make_worker, mock_options={"poll_wait": LONG_POLL_S})
    loop = poller_mod.Poller(tg.worker.ctx, tg.rt, ring=tg.sub.ring,
                             sync_connect=lambda: tg.worker.db.connect("app"),
                             poll_timeout=LONG_POLL_S, disabled_sleep_s=DISABLED_SLEEP_S)
    tg.rt.mono = time.monotonic
    stop = asyncio.Event()
    task = asyncio.create_task(loop.run(stop))
    try:
        for _ in range(100):  # polling is running
            if len(tg.mock.method_calls("getUpdates")) >= 2:
                break
            await asyncio.sleep(0.05)
        assert len(tg.mock.method_calls("getUpdates")) >= 2

        result = await asyncio.to_thread(cli, "telegram", "disable")
        disabled_at = time.monotonic()
        assert result.code == 0 and result.json()["changed"] is True

        await asyncio.sleep(LONG_POLL_S + DISABLED_SLEEP_S + MARGIN_S + 2.0)
        starts = [c.at for c in tg.mock.method_calls("getUpdates")]
        late = [t - disabled_at for t in starts if t > disabled_at + LONG_POLL_S + MARGIN_S]
        assert late == [], late
        assert tg.state()["status"] == "disabled"
        count = len(starts)
        await asyncio.sleep(1.0)
        assert len(tg.mock.method_calls("getUpdates")) == count  # still nothing
        assert not await tg.rt.outbox_allowed()  # the outbox pauses too

        (_seq, actor_id, payload), = cli.config_changes()
        assert actor_id == "cli:telegram disable"
        assert (payload["setting"], payload["old"], payload["new"]) == (
            "telegram_enabled", "true", "false")

        assert (await asyncio.to_thread(cli, "telegram", "enable")).code == 0
        for _ in range(100):
            if len(tg.mock.method_calls("getUpdates")) > count:
                break
            await asyncio.sleep(0.05)
        assert len(tg.mock.method_calls("getUpdates")) > count
    finally:
        stop.set()
        await asyncio.wait_for(task, 10)
        await tg.sub.aclose()
