"""No full ledger verify on page loads; the verify API (spec 5.10.3, 5.11; QA G-06,
ADV-WEB-04) [REQ-UI-004, REQ-LED-006, REQ-CISO-020].

AT-048 L part: with ``verify_chain`` and ``verify_chain_async`` wrapped by
counting spies and every SQL statement of the operator pool recorded, an
operator loads ``/ledger``, ``/pending``, an incident page and a run page 10
times each. No spy call, no ``NOTIFY reflex_verify``, no statement that reads
the whole ``reflex.ledger`` table, ``verify_requested_at`` unchanged, and the
cached ``last_verify`` values rendered. Positive control: one
``POST /api/v1/ledger/verify`` queues exactly one verify (one notification).

AT-015 (429 clause): a second request inside 10 minutes gets 429 with
``Retry-After`` and ``retry_after_s``; once 600 s have passed it queues again.
"""

from __future__ import annotations

import re

import psycopg
import pytest
from psycopg import sql

from reflex.constants import TENANT_ZERO_ID

pytestmark = [pytest.mark.anyio]

LAST_VERIFY = {"ok": True, "entries_checked": 4321, "head_seq": 4321, "first_break_seq": None,
               "expected_hash": None, "actual_hash": None,
               "verified_at": "2026-12-13T03:00:04.551002Z", "trigger": "daily"}


class Recorder:
    def __init__(self) -> None:
        self.statements: list[str] = []

    def cursor_class(self):
        recorder = self

        class RecordingCursor(psycopg.AsyncCursor):
            async def execute(self, query, params=None, **kwargs):
                text = query.as_string(self.connection) if isinstance(
                    query, sql.Composable) else str(query)
                recorder.statements.append(text)
                return await super().execute(query, params, **kwargs)

        return RecordingCursor


@pytest.fixture
async def spied(make_operator, monkeypatch):
    from reflex.ledger import verify

    calls = {"n": 0}
    real_sync, real_async = verify.verify_chain, verify.verify_chain_async

    def spy_sync(*args, **kwargs):
        calls["n"] += 1
        return real_sync(*args, **kwargs)

    async def spy_async(*args, **kwargs):
        calls["n"] += 1
        return await real_async(*args, **kwargs)

    monkeypatch.setattr(verify, "verify_chain", spy_sync)
    monkeypatch.setattr(verify, "verify_chain_async", spy_async)
    recorder = Recorder()

    async def configure(conn):
        conn.cursor_factory = recorder.cursor_class()

    operator = await make_operator(configure=configure)
    return operator, recorder, calls


def _listener(operator) -> psycopg.Connection:
    conn = operator.db.connect("app")
    conn.execute("LISTEN reflex_verify")
    return conn


def _notifications(conn: psycopg.Connection) -> int:
    return sum(1 for _ in conn.notifies(timeout=0.5))


@pytest.mark.at("AT-048")
async def test_page_loads_never_run_a_verify(spied):
    operator, recorder, calls = spied
    operator.set_setting("last_verify", LAST_VERIFY)
    ids = operator.insert_proposal()
    for i in range(3):
        operator.append_config_changed(f"entry {i}")
    _uid, password = operator.create_user("alice", approver_of=(TENANT_ZERO_ID,))
    client, _token = await operator.signed_in("alice", password)
    listener = _listener(operator)
    try:
        recorder.statements.clear()
        for path in ("/ledger", "/pending", f"/incidents/{ids['incident_id']}",
                     f"/runs/{ids['run_id']}"):
            for _ in range(10):
                response = await client.get(path)
                assert response.status_code == 200, path
                if path == "/ledger":
                    for value in ("4321", "2026-12-13T03:00:04.551002Z", "daily",
                                  "Request a full verify with reflex ledger verify, or POST"
                                  " /api/v1/ledger/verify."):
                        assert value in response.text
        assert calls["n"] == 0
        assert _notifications(listener) == 0
    finally:
        listener.close()
    assert recorder.statements, "the statement recorder saw nothing"
    # `reflex\.ledger\b` does not match `reflex.ledger_head` (`_` is a word character).
    ledger_reads = [s for s in recorder.statements if re.search(r"reflex\.ledger\b", s)]
    assert ledger_reads, "the ledger and run pages read ledger rows"
    for statement in ledger_reads:
        assert "NOTIFY" not in statement.upper()
        assert "LIMIT" in statement or "subject->>'run_id' =" in statement, statement
    assert not any("NOTIFY" in s.upper() for s in recorder.statements)
    assert operator.setting("verify_requested_at") is None
    assert operator.setting("last_verify") == LAST_VERIFY


@pytest.mark.at("AT-048")
@pytest.mark.at("AT-015")
async def test_verify_request_queues_once_then_429(spied):
    operator, _recorder, calls = spied
    _uid, password = operator.create_user("alice")
    client, token = await operator.signed_in("alice", password)
    listener = _listener(operator)
    try:
        first = await client.post("/api/v1/ledger/verify", headers={"X-Reflex-CSRF": token})
        assert (first.status_code, first.json()) == (202, {"queued": True})
        assert _notifications(listener) == 1
        second = await client.post("/api/v1/ledger/verify", headers={"X-Reflex-CSRF": token})
        assert second.status_code == 429
        body = second.json()
        assert body["error"] == "rate_limited" and 590 <= body["retry_after_s"] <= 600
        assert second.headers["Retry-After"] == str(body["retry_after_s"])
        assert _notifications(listener) == 0
        # 600 s later the conditional upsert passes again.
        operator.execute("UPDATE reflex.settings SET value = to_jsonb(now() - interval"
                         " '600 seconds') WHERE key = 'verify_requested_at'")
        third = await client.post("/api/v1/ledger/verify", headers={"X-Reflex-CSRF": token})
        assert third.status_code == 202
        assert _notifications(listener) == 1
    finally:
        listener.close()
    assert calls["n"] == 0  # the API only queues; the worker runs the verify
    row = operator.query("SELECT updated_by FROM reflex.settings"
                         " WHERE key = 'verify_requested_at'")[0][0]
    assert row == f"operator:{_uid}"


@pytest.mark.at("AT-048")
async def test_concurrent_verify_requests_queue_once(spied):
    import asyncio

    operator, _recorder, _calls = spied
    _uid, password = operator.create_user("alice")
    client, token = await operator.signed_in("alice", password)
    results = await asyncio.gather(*[
        client.post("/api/v1/ledger/verify", headers={"X-Reflex-CSRF": token})
        for _ in range(4)])
    assert sorted(r.status_code for r in results) == [202, 429, 429, 429]


@pytest.mark.at("AT-048")
async def test_verify_result_api(spied):
    operator, _recorder, _calls = spied
    _uid, password = operator.create_user("alice")
    client, token = await operator.signed_in("alice", password)
    assert (await client.get("/api/v1/ledger/verify")).json() == {"ok": None}
    operator.set_setting("last_verify", LAST_VERIFY)
    assert (await client.get("/api/v1/ledger/verify")).json() == LAST_VERIFY
    oversized = await client.post("/api/v1/ledger/verify", content=b"x" * 2048,
                                  headers={"X-Reflex-CSRF": token})
    assert oversized.status_code == 413
    assert operator.setting("verify_requested_at") is None
