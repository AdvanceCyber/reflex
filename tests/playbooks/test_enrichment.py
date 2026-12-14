"""AT-031 (part): enrichment never delays intake, needs a key, caches 24 h; the card's
history line (spec 6.9, 6.6) [REQ-PB-006, REQ-PB-007, REQ-PB-008].

Providers are mocked (QA plan section 2: no real provider is called in any
test); the endpoint and field names are VERIFY items (QA G-17). The card edit
that adds the score is asserted under marker ``wp17``.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
import time

import httpx
import pytest
import respx

from conftest import insert_run
from p1_support import GLOBAL_V4, MACHINE_ENV, assert_unseeded, enable_p1, post, runs
from reflex.services import enrichment
from reflex.services.enrichment import (
    ABUSEIPDB,
    GREYNOISE,
    EnrichmentTask,
    Provider,
    enabled_providers,
    enrich_run,
)

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-031")]

X, Y = GLOBAL_V4[3], GLOBAL_V4[4]
# Obviously fake fixed test keys (never real credentials).
FAKE_ABUSE_KEY = "test-abuseipdb-key-not-real"
FAKE_GREY_KEY = "test-greynoise-key-not-real"
ABUSE_BODY = {"data": {"abuseConfidenceScore": 87, "totalReports": 41}}
GREY_BODY = {"ip": X, "noise": True, "riot": False, "classification": "malicious",
             "name": "unknown"}


@pytest.fixture
async def m(make_machine):
    machine = await make_machine(env=MACHINE_ENV, pool_size=1)
    enable_p1(machine.db)
    assert_unseeded(X, Y)
    return machine


class Recorder:
    """A mock transport for both providers that counts calls."""

    def __init__(self, delay_s: float = 0.0) -> None:
        self.calls: list[httpx.Request] = []
        self.delay_s = delay_s

    async def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if self.delay_s:
            await asyncio.sleep(self.delay_s)
        if request.url.host == "api.abuseipdb.com":
            return httpx.Response(200, json=ABUSE_BODY)
        return httpx.Response(200, json=GREY_BODY)

    def factory(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler),
                                 timeout=enrichment.HTTP_TIMEOUT_S, follow_redirects=False)


PROVIDERS = [Provider(ABUSEIPDB, FAKE_ABUSE_KEY), Provider(GREYNOISE, FAKE_GREY_KEY)]


def test_providers_need_a_non_empty_key():
    assert enabled_providers(None, None) == []
    assert enabled_providers("", "") == []
    assert [p.name for p in enabled_providers(FAKE_ABUSE_KEY, None)] == [ABUSEIPDB]
    assert [p.name for p in enabled_providers(None, FAKE_GREY_KEY)] == [GREYNOISE]


def test_provider_keys_never_appear_in_repr():
    text = repr(PROVIDERS) + str(PROVIDERS)
    assert FAKE_ABUSE_KEY not in text and FAKE_GREY_KEY not in text


async def test_no_keys_means_zero_provider_calls(m, make_worker):
    harness = await make_worker()
    with respx.mock(assert_all_called=False) as mock:
        abuse = mock.get(enrichment.ABUSEIPDB_URL).respond(200, json=ABUSE_BODY)
        grey = mock.route(host="api.greynoise.io").respond(200, json=GREY_BODY)
        stop = asyncio.Event()
        task = asyncio.ensure_future(enrichment.make_duty(None, "", password="unused")(
            harness.ctx, stop))
        await post(m, X)
        (run_id, *_), = runs(m)
        assert await enrich_run(m.pool, str(run_id), enabled_providers(None, None),
                                test_mode=True) is None
        await asyncio.sleep(0.3)
        stop.set()
        await asyncio.wait_for(task, 5)
        assert abuse.call_count == 0 and grey.call_count == 0
    assert m.query("SELECT enrichment FROM reflex.runs WHERE id = %s", (run_id,)) == [(None,)]


async def test_intake_is_not_delayed_by_a_slow_provider(m, make_worker, caplog):
    harness = await make_worker()
    slow = Recorder(delay_s=10.0)
    task_obj = EnrichmentTask(PROVIDERS, password=m.db.cluster.app_password,
                              client_factory=slow.factory, sweep_interval_s=0.2)
    stop = asyncio.Event()
    with caplog.at_level(logging.WARNING, logger="reflex.enrichment"):
        task = asyncio.ensure_future(task_obj.run(harness.ctx, stop))
        try:
            await asyncio.sleep(0.5)  # LISTEN is in place
            started = time.monotonic()
            await post(m, X)
            elapsed = time.monotonic() - started
            assert elapsed < 0.5, elapsed
            (run_id, *_), = runs(m)
            # Both providers time out (3 s each, sequential); the run gets an empty result.
            deadline = time.monotonic() + 15
            while m.query("SELECT enrichment FROM reflex.runs WHERE id = %s",
                          (run_id,)) == [(None,)]:
                assert time.monotonic() < deadline, "enrichment never finished"
                await asyncio.sleep(0.2)
        finally:
            stop.set()
            await asyncio.wait_for(task, 10)
    assert m.query("SELECT enrichment FROM reflex.runs WHERE id = %s", (run_id,)) == [({},)]
    errors = [r for r in caplog.records if getattr(r, "event", "") == "enrichment_error"]
    assert {(r.provider, getattr(r, "class")) for r in errors} == {(ABUSEIPDB, "timeout"),
                                                                    (GREYNOISE, "timeout")}
    assert all(FAKE_ABUSE_KEY not in r.getMessage() and FAKE_GREY_KEY not in r.getMessage()
               for r in caplog.records)
    # The card keeps "Enrichment: none" and its priority (no edit for an empty result).
    text, priority, version = m.query(
        "SELECT desired_text, priority, desired_version FROM reflex.telegram_messages"
        " WHERE run_id = %s", (run_id,))[0]
    assert "Enrichment: none" in text and priority == 1 and version == 1


async def test_results_are_cached_for_24_hours(m):
    rec = Recorder()
    await post(m, X)
    (first, *_), = runs(m)
    result = await enrich_run(m.pool, str(first), PROVIDERS, test_mode=True,
                              client_factory=rec.factory)
    assert result[ABUSEIPDB]["score"] == 87 and result[ABUSEIPDB]["reports"] == 41
    assert result[GREYNOISE]["classification"] == "malicious"
    assert len(rec.calls) == 2
    sent = {c.url.host: c for c in rec.calls}
    assert sent["api.abuseipdb.com"].url.params["ipAddress"] == X
    assert sent["api.abuseipdb.com"].headers["Key"] == FAKE_ABUSE_KEY
    assert sent["api.greynoise.io"].url.path.endswith(f"/{X}")

    # A second run for the same address within 24 h: served from the cache.
    with m.db.connect("app") as conn:
        conn.execute("UPDATE reflex.approvals SET status = 'expired', decided_at = now()")
        conn.execute("UPDATE reflex.runs SET state = 'expired'")
    fetched = m.query("SELECT min(fetched_at) FROM reflex.enrichment_cache")[0][0]
    await m.freeze(fetched + dt.timedelta(hours=23, minutes=59))
    await post(m, X)
    second = runs(m)[-1][0]
    assert await enrich_run(m.pool, str(second), PROVIDERS, test_mode=True,
                            client_factory=rec.factory) == result
    assert len(rec.calls) == 2

    # After 24 h the cache entry is stale and the providers are asked again.
    with m.db.connect("app") as conn:
        conn.execute("UPDATE reflex.approvals SET status = 'expired', decided_at = now()"
                     " WHERE status = 'pending'")
        conn.execute("UPDATE reflex.runs SET state = 'expired' WHERE state = 'proposed'")
    await m.freeze(fetched + dt.timedelta(hours=24, seconds=1))
    await post(m, X)
    third = runs(m)[-1][0]
    await enrich_run(m.pool, str(third), PROVIDERS, test_mode=True, client_factory=rec.factory)
    assert len(rec.calls) == 4


async def test_enrichment_only_while_proposed(m):
    rec = Recorder()
    await post(m, X)
    (run_id, *_), = runs(m)
    with m.db.connect("app") as conn:
        conn.execute("UPDATE reflex.approvals SET status = 'expired', decided_at = now()")
        conn.execute("UPDATE reflex.runs SET state = 'expired'")
    updated = m.query("SELECT updated_at FROM reflex.runs WHERE id = %s", (run_id,))[0][0]
    assert await enrich_run(m.pool, str(run_id), PROVIDERS, test_mode=True,
                            client_factory=rec.factory) is None
    assert rec.calls == []
    # The cooldown clock (updated_at) is untouched (W-A47-04).
    assert m.query("SELECT updated_at, enrichment FROM reflex.runs WHERE id = %s",
                   (run_id,)) == [(updated, None)]


@pytest.mark.parametrize("status, body, cls", [
    (500, {}, "http_500"), (302, {}, "redirect"), (200, {"data": {"abuseConfidenceScore": 900,
                                                                  "totalReports": 1}},
                                                   "bad_field"),
    (200, {"nope": 1}, "bad_body"),
])
async def test_bad_provider_answers_are_logged_and_dropped(status, body, cls, caplog):
    def handler(request: httpx.Request) -> httpx.Response:
        headers = {"Location": "https://example.invalid/"} if status == 302 else {}
        return httpx.Response(status, json=body, headers=headers)

    def factory() -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=False)

    with caplog.at_level(logging.WARNING, logger="reflex.enrichment"):
        assert await enrichment.lookup(PROVIDERS[0], X, factory) is None
    (record,) = [r for r in caplog.records if getattr(r, "event", "") == "enrichment_error"]
    assert getattr(record, "class") == cls and record.provider == ABUSEIPDB


async def test_history_line_three_alerts_one_prior_block(m):
    now = m.query("SELECT now()")[0][0]
    with m.db.connect("app") as conn:  # one prior P1 run that was dispatched (and its alert)
        insert_run(conn, "rolled_back", srcip=X, created_at=now - dt.timedelta(days=2),
                   updated_at=now - dt.timedelta(days=1),
                   dispatched_at=now - dt.timedelta(days=2))
    for _ in range(2):  # two more prior alerts that do not trigger P1
        await post(m, X, rule_id="5763")
    await post(m, X)
    (text,), = m.query("SELECT desired_text FROM reflex.telegram_messages WHERE kind = 'card'")
    assert "History: 3 alerts, 1 prior block in 7 days" in text


@pytest.mark.wp17
async def test_card_edit_adds_the_score(m):
    rec = Recorder()
    await post(m, X)
    (run_id, *_), = runs(m)
    await enrich_run(m.pool, str(run_id), PROVIDERS, test_mode=True, client_factory=rec.factory)
    text, priority, version = m.query(
        "SELECT desired_text, priority, desired_version FROM reflex.telegram_messages"
        " WHERE run_id = %s", (run_id,))[0]
    assert ("Enrichment: AbuseIPDB 87/100 (41 reports); GreyNoise malicious, unknown"
            in text)
    assert priority == 1 and version == 2
