"""The 10.4 ``security leak-export`` and ``leak-scan-db`` commands (spec 10.4, 12.8, 5.5.2)
[REQ-SEC-009, REQ-LED-007, REQ-RB-008, REQ-CISO-013].

``leak-export --kind tokens`` refuses a terminal on stdout and writes the rollback
tokens of the runs and the dispatch JWTs of the nonces created since ``--since``,
the JWTs rebuilt byte-identical to the ones the dispatcher sent (5.5.2). Piped
into ``leak-scan-db``, those values find nothing in the database after a real
dispatch (no token is stored or ledgered), while a planted copy is counted and
never printed (counts only).
"""

from __future__ import annotations

import datetime as dt
import json

import pytest

from conftest import TEST_AGENT_ID
from dispatch_support import FakeTime, Keys, approved_run, enable_dispatch
from mocks.n8n_engine import EngineMock
from reflex.constants import TENANT_ZERO_ID
from reflex.crypto import rollback_token
from reflex.worker.dispatcher import Dispatcher

pytestmark = [pytest.mark.anyio]

SINCE = "2000-01-01T00:00:00Z"


def write_keys(cli, keys: Keys) -> None:
    directory = cli.environ["REFLEX_SECRETS_DIR"]
    for name, value in (("dispatch_jwt_key", keys.dispatch_text),
                        ("rollback_token_keyring", keys.ring_text)):
        with open(f"{directory}/{name}", "w", encoding="utf-8") as fh:
            fh.write(value + "\n")


async def dispatch_runs(worker, keys: Keys, *srcips: str) -> list[tuple[str, str]]:
    """Dispatch one approved run per address through the real dispatcher; (run_id, bearer)."""
    enable_dispatch(worker)
    fake = FakeTime()
    out = []
    for srcip in srcips:
        with worker.db.connect("super") as conn:
            ids = approved_run(conn, srcip)
        dispatcher = Dispatcher(keys.dispatch_key, keys.ring,
                                password=worker.db.cluster.app_password,
                                sleep=fake.sleep, clock=fake.clock)
        try:
            with EngineMock(script=(202,)) as engine:
                await dispatcher.scan(worker.ctx)
                await dispatcher.drain()
        finally:
            await dispatcher.close()
        (request,) = engine.requests
        out.append((ids["run_id"], request.bearer))
    return out


def test_leak_export_refuses_a_terminal_and_missing_keys(cli):
    before = cli.query("SELECT count(*) FROM reflex.ledger")
    result = cli("security", "leak-export", "--kind", "tokens", "--since", SINCE,
                 stdout_tty=True)
    assert result.code == 1 and result.out == ""
    assert json.loads(result.err.strip().splitlines()[-1])["error"] == "stdout_is_terminal"
    result = cli("security", "leak-export", "--kind", "tokens", "--since", SINCE)
    assert result.code == 1 and result.out == ""
    assert json.loads(result.err.strip().splitlines()[-1])["error"] == "keys_unavailable"
    assert cli("security", "leak-export", "--kind", "tokens", "--since", "yesterday").code == 65
    assert cli.query("SELECT count(*) FROM reflex.ledger") == before


async def test_leak_export_rebuilds_the_sent_tokens_byte_identical(cli, worker):
    keys = Keys()
    write_keys(cli, keys)
    (run_a, bearer_a), (run_b, bearer_b) = await dispatch_runs(
        worker, keys, "45.77.10.41", "45.77.10.42")
    with worker.db.connect("super") as conn:  # a proposed run has no rollback_key_id yet
        approved_run(conn, "45.77.10.43")
    result = cli("security", "leak-export", "--kind", "tokens", "--since", SINCE)
    assert result.code == 0, result.err
    ring = keys.ring
    expected_rb = [rollback_token.for_run(ring, "k1", run_a, "45.77.10.41", TEST_AGENT_ID),
                   rollback_token.for_run(ring, "k1", run_b, "45.77.10.42", TEST_AGENT_ID)]
    assert result.out.splitlines() == expected_rb + [bearer_a, bearer_b]
    assert result.err == ""

    # --since after everything: nothing to export.
    later = (worker.db_now() + dt.timedelta(minutes=5)).isoformat()
    result = cli("security", "leak-export", "--kind", "tokens", "--since", later)
    assert result.code == 0 and result.out == ""


async def test_leak_export_refuses_when_a_kid_left_the_ring(cli, worker):
    keys = Keys()
    await dispatch_runs(worker, keys, "45.77.10.44")
    keys.rotate("k2")
    del keys.rollback_entries["k1"]
    write_keys(cli, keys)
    result = cli("security", "leak-export", "--kind", "tokens", "--since", SINCE)
    assert result.code == 1 and result.out == ""
    assert json.loads(result.err.strip().splitlines()[-1])["error"] == "cannot_rebuild"


async def test_exported_values_are_absent_from_the_database_counts_only(cli, worker):
    keys = Keys()
    write_keys(cli, keys)
    await dispatch_runs(worker, keys, "45.77.10.45")
    exported = cli("security", "leak-export", "--kind", "tokens", "--since", SINCE).out
    assert len(exported.splitlines()) == 2

    assert cli("security", "leak-scan-db", "--since", SINCE, stdin=exported, tty=True).code == 1
    result = cli("security", "leak-scan-db", "--since", SINCE, stdin=exported)
    assert result.code == 0, result.err
    assert result.json() == {"ledger": 0, "telegram_messages": 0, "dispatch_attempts": 0,
                             "runs": 0}

    rb_value = exported.splitlines()[0]
    cli.execute("INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id, desired_text,"
                " priority) VALUES (%s, 'notice', 1, %s, 2)",
                (TENANT_ZERO_ID, f"Reflex notice: leaked {rb_value}"))
    result = cli("security", "leak-scan-db", "--since", SINCE, stdin=exported)
    assert result.code == 1 and result.json()["telegram_messages"] == 1
    assert rb_value not in result.out and rb_value not in result.err
