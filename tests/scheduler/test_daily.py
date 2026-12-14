"""Daily jobs, the anchor job and ``reflex ledger anchor-now`` (spec 4.5, 6.8, 12.4, 12.5,
12.7, 12.8) [REQ-LED-006, REQ-LED-008, REQ-OPS-010, REQ-CISO-022].

- each job runs once per UTC day, tracked in ``settings.daily_jobs``; a restart
  re-runs only a missed job;
- 03:00 verify: ok → ``last_verify`` (trigger ``daily``); a broken chain → the
  12.5 path (both flags, one notice, no ledger entry);
- 03:05 anchor: the head read before the ``ledger_head_anchored`` append equals
  the Telegram anchor text and the ``anchor.log`` line; a failed log write is
  retried until it succeeds that day;
- anchor-now: same job with actor ``cli:ledger anchor-now``, idempotent,
  runs while a worker holds ``LOCK_SCHEDULER`` and is ``anchor_busy`` while
  another anchor holds ``LOCK_ANCHOR`` (erratum E-01), never touches
  ``settings.daily_jobs``.
"""

from __future__ import annotations

import datetime as dt
import re

import psycopg
import pytest

from reflex.constants import LOCK_ANCHOR, LOCK_SCHEDULER, TENANT_ZERO_ID
from reflex.ledger.append import append_events
from reflex.ledger.events import Event
from reflex.worker.daily import DailyJobs, due_jobs

pytestmark = pytest.mark.anyio

DAY = dt.date(2026, 12, 13)


def _at(hh: int, mm: int, ss: int = 0) -> dt.datetime:
    return dt.datetime(DAY.year, DAY.month, DAY.day, hh, mm, ss, tzinfo=dt.UTC)


def _seed(harness, n: int = 3) -> None:
    with harness.db.connect("app") as conn, conn.transaction():
        append_events(conn, [Event(event_type="config_changed", tenant_id=TENANT_ZERO_ID,
                                   actor_type="cli", actor_id="cli:test",
                                   payload={"setting": "s", "old": str(i), "new": str(i + 1),
                                            "note": "seed"}) for i in range(n)])


def test_due_jobs_follow_the_utc_schedule():
    assert due_jobs(_at(2, 59), {}) == []
    assert due_jobs(_at(3, 0), {}) == ["verify"]
    assert due_jobs(_at(3, 5), {"verify": "2026-12-13"}) == ["anchor"]
    assert due_jobs(_at(3, 30), {"verify": "2026-12-12"}) == ["verify", "anchor", "retention"]
    assert due_jobs(_at(23, 0), {"verify": "2026-12-13", "anchor": "2026-12-13",
                                 "retention": "2026-12-13"}) == []


async def test_each_job_runs_once_per_day_and_a_restart_reruns_only_missed_jobs(worker):
    _seed(worker)
    await worker.freeze(_at(3, 1))
    assert await DailyJobs(worker.ctx).run_due() == ["verify"]
    assert await DailyJobs(worker.ctx).run_due() == []
    last = worker.setting("last_verify")
    assert last["ok"] is True and last["trigger"] == "daily" and last["head_seq"] == 3
    # A restart at 03:40: verify already ran today, so only anchor and retention run.
    await worker.freeze(_at(3, 40))
    assert await DailyJobs(worker.ctx).run_due() == ["anchor", "retention"]
    assert worker.setting("daily_jobs") == {"verify": "2026-12-13", "anchor": "2026-12-13",
                                            "retention": "2026-12-13"}
    assert await DailyJobs(worker.ctx).run_due() == []
    # The next day everything is due again.
    await worker.freeze(_at(3, 40) + dt.timedelta(days=1))
    assert await DailyJobs(worker.ctx).run_due() == ["verify", "anchor", "retention"]


async def test_daily_verify_failure_takes_the_integrity_path(worker):
    _seed(worker)
    worker.set_setting("dispatch_enabled", True)
    with worker.db.connect("super") as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute("UPDATE reflex.ledger SET payload = jsonb_set(payload, '{note}',"
                     " '\"tampered\"') WHERE seq = 2")
    before = len(worker.events())
    await worker.freeze(_at(3, 0, 30))
    assert await DailyJobs(worker.ctx).run_due() == ["verify"]
    last = worker.setting("last_verify")
    assert last["ok"] is False and last["first_break_seq"] == 2 and last["trigger"] == "daily"
    assert worker.setting("integrity_failed") is True
    assert worker.setting("dispatch_enabled") is False
    assert worker.query("SELECT updated_by FROM reflex.settings WHERE key = 'integrity_failed'"
                        ) == [("system:integrity",)]
    assert worker.notices() == ["Reflex notice: LEDGER VERIFY FAILED at seq 2. Act kill switch"
                                " engaged; rollbacks continue."]
    assert len(worker.events()) == before  # no ledger entry on this path (A-38)
    assert worker.setting("daily_jobs") == {"verify": "2026-12-13"}


async def test_anchor_job_values_agree_across_the_three_sinks(worker):
    _seed(worker, 2)
    head_seq, head_hash = worker.query("SELECT seq, hash FROM reflex.ledger_head")[0]
    await worker.freeze(_at(3, 6))
    worker.set_setting("daily_jobs", {"verify": "2026-12-13"})
    assert await DailyJobs(worker.ctx).run_due() == ["anchor"]

    (event,) = worker.events("ledger_head_anchored")
    _seq, _t, actor_type, actor_id, subject, payload = event
    assert (actor_type, actor_id, subject) == ("system", "system:anchor", {})
    assert payload == {"anchored_seq": head_seq, "anchored_hash": bytes(head_hash).hex(),
                       "sinks": "telegram,anchor_log"}
    (text, priority), = worker.query(
        "SELECT desired_text, priority FROM reflex.telegram_messages WHERE kind = 'anchor'")
    match = re.fullmatch(r"Reflex ledger anchor: seq=(\d+) hash=([0-9a-f]{64}) at=(\S+)", text)
    assert match and int(match.group(1)) == head_seq and priority == 2
    assert match.group(2) == bytes(head_hash).hex()
    line = worker.paths.anchor_log.read_text(encoding="ascii")
    assert line == f"reflex-anchor seq={head_seq} hash={match.group(2)} at={match.group(3)}\n"
    assert worker.setting("last_anchor") == {"seq": head_seq, "hash": match.group(2),
                                             "at": match.group(3), "log_written": True}


async def test_anchor_log_failure_is_retried_until_it_succeeds(make_worker, tmp_path):
    missing = tmp_path / "not-yet" / "anchor.log"
    harness = await make_worker(env={"REFLEX_ANCHOR_LOG": str(missing)})
    _seed(harness, 1)
    # Today in database time, so the retry is still "that day" (12.7).
    now = harness.db_now()
    today_0306 = now.replace(hour=3, minute=6, second=0, microsecond=0)
    await harness.freeze(max(now, today_0306))
    harness.set_setting("daily_jobs", {"verify": now.date().isoformat()})
    done = await DailyJobs(harness.ctx).run_due()
    assert "anchor" in done
    assert harness.setting("last_anchor")["log_written"] is False
    missing.parent.mkdir()
    await DailyJobs(harness.ctx).run_due()
    assert harness.setting("last_anchor")["log_written"] is True
    assert missing.read_text(encoding="ascii").startswith("reflex-anchor seq=1 hash=")


async def test_ledger_append_failure_in_a_daily_job_takes_the_12_5_1_path(worker):
    _seed(worker, 2)
    with worker.db.connect("super") as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute("UPDATE reflex.ledger_head SET seq = 1")
    await worker.freeze(_at(3, 6))
    worker.set_setting("daily_jobs", {"verify": "2026-12-13"})
    assert await DailyJobs(worker.ctx).run_due() == []
    assert worker.setting("integrity_failed") is True
    assert worker.setting("last_verify")["trigger"] == "append_failure"
    assert worker.query("SELECT count(*) FROM reflex.telegram_messages WHERE kind = 'anchor'"
                        ) == [(0,)]  # the anchor transaction rolled back in full


# --------------------------------------------------------------------------
# reflex ledger anchor-now (12.8)
# --------------------------------------------------------------------------
def test_anchor_now_is_idempotent_and_leaves_daily_jobs_alone(cli, tmp_path):
    log = tmp_path / "anchor.log"
    extra = {"REFLEX_ANCHOR_LOG": str(log)}
    assert cli("dispatch", "enable").code == 0
    first = cli("ledger", "anchor-now", "--reason", "drill anchor for AT-051", extra=extra)
    assert first.code == 0, first.err
    assert first.json()["anchored_seq"] == 1
    again = cli("ledger", "anchor-now", "--reason", "second drill anchor", extra=extra)
    assert again.code == 0, again.err
    assert again.json() == {**first.json(), "already_anchored": True}
    assert cli.query("SELECT count(*) FROM reflex.ledger"
                     " WHERE event_type = 'ledger_head_anchored'") == [(1,)]
    assert len(log.read_text(encoding="ascii").splitlines()) == 1
    assert cli.setting("daily_jobs") is None
    assert cli.setting("last_anchor")["log_written"] is True
    # New history makes the next anchor-now anchor again (the previous anchor included).
    assert cli("dispatch", "disable").code == 0
    third = cli("ledger", "anchor-now", "--reason", "third drill anchor", extra=extra)
    assert third.code == 0 and third.json()["anchored_seq"] == 3


def test_anchor_now_runs_while_a_worker_holds_the_scheduler_lock(cli, tmp_path):
    """Erratum E-01: the active worker's LOCK_SCHEDULER does not block anchor-now."""
    extra = {"REFLEX_ANCHOR_LOG": str(tmp_path / "anchor.log")}
    assert cli("dispatch", "enable").code == 0
    with psycopg.connect(cli.db.conninfo("app"), autocommit=True) as holder:
        assert holder.execute("SELECT pg_try_advisory_lock(%s::bigint)",
                              (LOCK_SCHEDULER,)).fetchone()[0]
        result = cli("ledger", "anchor-now", "--reason", "drill anchor for AT-051",
                     extra=extra)
    assert result.code == 0, result.error()
    assert result.json()["anchored_seq"] == 1


def test_anchor_now_refuses_while_another_anchor_holds_the_anchor_lock(cli, monkeypatch):
    from reflex.cli.commands import ledger

    monkeypatch.setattr(ledger, "ANCHOR_NOW_LOCK_WAIT_S", 0.3)
    with psycopg.connect(cli.db.conninfo("app"), autocommit=True) as holder:
        assert holder.execute("SELECT pg_try_advisory_lock(%s::bigint)",
                              (LOCK_ANCHOR,)).fetchone()[0]
        result = cli("ledger", "anchor-now", "--reason", "drill anchor for AT-051")
    assert result.code == 1
    assert result.error()["error"] == "anchor_busy"
    assert cli.ledger_count() == 0


def test_anchor_now_reason_is_validated(cli):
    result = cli("ledger", "anchor-now", "--reason", "short")
    assert result.code == 64

