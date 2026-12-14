"""AT-054: retention purges raw alert JSON older than 180 days and the ledger still verifies
(spec 12.4) [REQ-DATA-005].

Alerts arrive through the real intake (so each has its ``alert_received``
entry with ``raw_sha256``); some are then back-dated to 181 days. Retention
runs as ``reflex_app`` in batches; it also deletes sessions revoked or expired
more than 7 days ago and expired enrichment-cache rows.
"""

from __future__ import annotations

import copy
import datetime as dt
import secrets

import pytest

from conftest import load_alert
from reflex.constants import TENANT_ZERO_ID
from reflex.ledger.verify import verify_chain
from reflex.services.retention import run_retention

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-054")]


async def _post(machine, n: int) -> list[str]:
    ids = []
    for i in range(n):
        alert = copy.deepcopy(load_alert("selftest_101470.json"))
        alert["id"] = f"1765{i:06d}.{secrets.randbelow(10**6)}"
        response = await machine.post(alert)
        assert response.status_code == 202, response.text
        ids.append(response.json()["alert_id"])
    return ids


async def test_raw_older_than_180_days_purged_and_verify_still_ok(worker, machine):
    old = await _post(machine, 5)
    young = await _post(machine, 2)
    now = worker.db_now()
    worker.execute("UPDATE reflex.alerts SET received_at = %s WHERE id = ANY(%s::uuid[])",
                   (now - dt.timedelta(days=181), old))
    worker.execute("UPDATE reflex.alerts SET received_at = %s WHERE id = ANY(%s::uuid[])",
                   (now - dt.timedelta(days=179), young))
    hashes_before = dict(worker.query("SELECT id::text, raw_sha256 FROM reflex.alerts"))
    ledger_before = worker.query("SELECT seq, hash FROM reflex.ledger ORDER BY seq")

    result = await run_retention(worker.pool, test_mode=True, batch=2)
    assert result.raw_purged == 5

    rows = dict(worker.query("SELECT id::text, raw IS NULL AND raw_purged_at IS NOT NULL"
                             " FROM reflex.alerts"))
    assert {k for k, purged in rows.items() if purged} == set(old)
    assert worker.query("SELECT raw_sha256 FROM reflex.alerts WHERE id = ANY(%s::uuid[])",
                        (young,)) != []
    assert dict(worker.query("SELECT id::text, raw_sha256 FROM reflex.alerts")) == hashes_before
    # The ledger is untouched and still verifies: alert_received carries raw_sha256.
    assert worker.query("SELECT seq, hash FROM reflex.ledger ORDER BY seq") == ledger_before
    for (payload,) in worker.query("SELECT payload FROM reflex.ledger"
                                   " WHERE event_type = 'alert_received'"):
        assert len(payload["raw_sha256"]) == 64
    with worker.db.connect("app") as conn:
        result_verify = verify_chain(conn)
    assert result_verify.ok and result_verify.entries_checked == len(ledger_before)

    # A second run finds nothing left to purge.
    assert (await run_retention(worker.pool, test_mode=True)).raw_purged == 0


async def test_sessions_and_enrichment_cache_cleanup(worker):
    now = worker.db_now()
    with worker.db.connect("super") as conn:
        user_id = conn.execute(
            "INSERT INTO reflex.users (tenant_id, username, password_hash, roles_version)"
            " VALUES (%s, 'marc', '$argon2id$test', 1) RETURNING id",
            (TENANT_ZERO_ID,)).fetchone()[0]

        def session(revoked, expires):
            conn.execute(
                "INSERT INTO reflex.sessions (tenant_id, user_id, session_hash, csrf_hash,"
                " roles_version, absolute_expires_at, revoked_at) VALUES (%s, %s, %s, %s, 1,"
                " %s, %s)", (TENANT_ZERO_ID, user_id, secrets.token_bytes(32),
                             secrets.token_bytes(32), expires, revoked))

        session(now - dt.timedelta(days=8), now + dt.timedelta(hours=1))   # revoked 8 d ago
        session(now - dt.timedelta(days=6), now + dt.timedelta(hours=1))   # revoked 6 d ago
        session(None, now - dt.timedelta(days=8))                          # expired 8 d ago
        session(None, now - dt.timedelta(days=1))                          # expired 1 d ago
        session(None, now + dt.timedelta(hours=8))                         # live
        for provider, ip, expires in (("abuseipdb", "203.0.113.1", now - dt.timedelta(hours=1)),
                                      ("greynoise", "203.0.113.1", now + dt.timedelta(hours=1))):
            conn.execute("INSERT INTO reflex.enrichment_cache (provider, ip, result, expires_at)"
                         " VALUES (%s, %s, '{}', %s)", (provider, ip, expires))
    result = await run_retention(worker.pool, test_mode=True,
                                 daily_job=("retention", now.date(), "system:scheduler"))
    assert (result.sessions_deleted, result.cache_deleted) == (2, 1)
    assert worker.query("SELECT count(*) FROM reflex.sessions") == [(3,)]
    assert worker.query("SELECT provider FROM reflex.enrichment_cache") == [("greynoise",)]
    assert worker.setting("daily_jobs") == {"retention": now.date().isoformat()}
    assert worker.events() == []  # retention never touches the ledger
