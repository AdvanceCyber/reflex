"""AT-061 (skip part): an alert storm stops at 20 pending approvals (spec 10.3 check 8, 6.7)
[REQ-PB-009].

WP-12 covers the ``rate_limited`` skips, their count and the storm notice row
T1 queues (at most one per tenant per 15 minutes, ``<n>`` = the
``rate_limited`` entries since the previous notice). WP-17 (marker ``wp17``,
AT-061 full): the outbox sends exactly one summary notice for the burst after
the 20 cards, honours a mocked 429 ``retry_after``, and sends the 20 T3r card
edits of one revalidation tick at priority 0 ahead of a queued notice (QA
W-A47-09, REQ-TG-013).
"""

from __future__ import annotations

import datetime as dt

import pytest

from p1_support import GLOBAL_V4, MACHINE_ENV, assert_unseeded, enable_p1, ledger, post
from reflex.constants import TENANT_ZERO_ID
from reflex.services.proposal import STORM_NOTICE, STORM_SETTING
from reflex.worker.scheduler import step_revalidation
from telegram_support import APPROVER_TG, build

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-061")]


def _notices(m) -> list[tuple]:
    return m.query("SELECT desired_text, priority, chat_id FROM reflex.telegram_messages"
                   " WHERE kind = 'notice' ORDER BY created_at, id")


async def test_sixty_addresses_give_twenty_proposals_and_forty_rate_limited(make_machine):
    m = await make_machine(env=MACHINE_ENV, pool_size=1)
    enable_p1(m.db)
    addresses = GLOBAL_V4[:60]
    assert_unseeded(*addresses)
    for address in addresses:
        await post(m, address)

    assert len(ledger(m, "proposal_created")) == 20
    skipped = ledger(m, "proposal_skipped")
    assert [r[5]["reason"] for r in skipped] == ["rate_limited"] * 40
    assert [r[5]["srcip"] for r in skipped] == list(addresses[20:])
    assert m.query("SELECT count(*) FROM reflex.approvals WHERE status = 'pending'")[0][0] == 20
    assert m.query("SELECT count(*) FROM reflex.runs")[0][0] == 20

    # Exactly one storm notice for the burst; the other 39 skips are counted.
    assert _notices(m) == [(STORM_NOTICE.format(n=1), 2, m.ctx.settings.approval_chat_id)]
    value = m.query("SELECT value FROM reflex.settings WHERE tenant_id = %s AND key = %s",
                    (TENANT_ZERO_ID, STORM_SETTING))[0][0]
    assert value["suppressed"] == 39

    # 15 minutes later the next rate_limited skip reports the 40 since the last notice.
    first_at = dt.datetime.fromisoformat(value["at"].replace("Z", "+00:00"))
    await m.freeze(first_at + dt.timedelta(seconds=899))
    await post(m, GLOBAL_V4[60])
    assert len(_notices(m)) == 1
    await m.freeze(first_at + dt.timedelta(seconds=901))
    await post(m, GLOBAL_V4[61])
    assert [n[0] for n in _notices(m)] == [STORM_NOTICE.format(n=1), STORM_NOTICE.format(n=41)]
    assert len(ledger(m, "proposal_skipped")) == 42


@pytest.mark.wp17
async def test_storm_through_the_outbox_one_notice_retry_after_and_edits_first(
        make_machine, make_worker):
    tg = await build(make_machine, make_worker, pool_size=4)
    try:
        addresses = GLOBAL_V4[:60]
        assert_unseeded(*addresses, GLOBAL_V4[60])
        for address in addresses:
            await post(tg.machine, address)
        assert len(ledger(tg.machine, "proposal_created")) == 20
        assert len(ledger(tg.machine, "proposal_skipped")) == 40

        # A 429 on the second send pauses the queue for retry_after; nothing is lost.
        first = await tg.outbox.send_one()
        assert (first.method, first.outcome) == ("sendMessage", "sent")
        tg.mock.fail("sendMessage", 429, "Too Many Requests: retry after 9", retry_after=9)
        limited = await tg.outbox.send_one()
        assert limited.outcome == "rate_limited"
        paused_at = tg.clock.now
        resumed = await tg.outbox.send_one()
        assert resumed.outcome == "sent" and resumed.row_id == limited.row_id
        assert tg.clock.now - paused_at >= 9 - 1e-9
        rest = await tg.drain()
        assert [r.outcome for r in rest] == ["sent"] * 19

        sent = [c.payload for c in tg.mock.calls if c.method == "sendMessage"]
        texts = [p["text"] for p in sent]
        storm = [t for t in texts if t == STORM_NOTICE.format(n=1)]
        assert len(storm) == 1 and texts[-1] == storm[0]  # priority 2: after the 20 cards
        assert all(p["chat_id"] == APPROVER_TG for p in sent)
        assert len(sent) == 22  # 21 messages plus the attempt the 429 refused
        assert len({p["text"] for p in sent if p.get("reply_markup")}) == 20

        # W-A47-09: one revalidation tick denies the 20 pending proposals (T3r); their
        # 20 card edits are queued at priority 0 and go ahead of a queued notice, under a
        # mocked 429 on the edits.
        tg.execute("INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id,"
                   " desired_text, priority) VALUES (%s, 'notice', %s, %s, 2)",
                   (TENANT_ZERO_ID, APPROVER_TG, "Reflex notice: queued before the tick"))
        refused_before = len(ledger(tg.machine, "decision_refused"))
        tg.worker.set_setting("dispatch_enabled", False)
        await step_revalidation(tg.worker.ctx)
        assert tg.query("SELECT count(*) FROM reflex.runs WHERE state = 'denied'")[0][0] == 20
        assert len(ledger(tg.machine, "decision_refused")) - refused_before == 20
        queued = tg.query("SELECT priority, count(*) FROM reflex.telegram_messages"
                          " WHERE kind = 'card' AND desired_version > sent_version"
                          " GROUP BY priority")
        assert queued == [(0, 20)]

        tg.mock.fail("editMessageText", 429, "Too Many Requests: retry after 4", retry_after=4)
        start = tg.clock.now
        results = await tg.drain()
        assert [r.outcome for r in results] == ["rate_limited"] + ["sent"] * 21
        assert [r.method for r in results[1:]] == ["editMessageText"] * 20 + ["sendMessage"]
        assert tg.clock.now - start >= 4 + 20 - 1e-9  # the pause, then 1 s pacing per send
        assert tg.query("SELECT count(*) FROM reflex.telegram_messages"
                        " WHERE desired_version > coalesce(sent_version, 0) OR failed")[0][0] == 0

        # The approvals are no longer pending: the next alert is a proposal, not rate_limited.
        tg.worker.set_setting("dispatch_enabled", True)
        await post(tg.machine, GLOBAL_V4[60])
        assert len(ledger(tg.machine, "proposal_created")) == 21
        assert len(ledger(tg.machine, "proposal_skipped")) == 40
    finally:
        await tg.sub.aclose()
