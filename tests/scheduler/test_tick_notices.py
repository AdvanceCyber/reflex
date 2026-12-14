"""Tick notices: intake stale and backup status (spec 4.5, 5.8.2, 6.7, 12.3)
[REQ-INTAKE-007, REQ-OPS-004].

- intake stale: one notice per stale period (``settings.intake_stale_notified_at``);
  the next accepted alert ends the period;
- backup status: the tick copies the status file into ``settings.last_backup``
  (the value ``/healthz`` and ``reflex status`` read); a failed run or a last
  success older than 26 h queues one notice per 24 h
  (``settings.backup_notice_last_at``).
"""

from __future__ import annotations

import datetime as dt
import json

import pytest

from conftest import load_alert
from reflex.services.status import last_backup_at
from reflex.worker.scheduler import (
    format_duration,
    step_backup_status,
    step_intake_stale,
)

pytestmark = pytest.mark.anyio

STALE = "Reflex notice: no alert received for {}. Check custom-reflex on the Wazuh manager."


def test_format_duration():
    assert format_duration(3600) == "1h 00m"
    assert format_duration(86400) == "24h 00m"
    assert format_duration(120) == "2m 00s"
    assert format_duration(90061) == "25h 01m"


async def test_intake_stale_one_notice_per_period(worker, machine):
    created = worker.query("SELECT created_at FROM reflex.tenants WHERE slug = 'tenant0'")[0][0]
    # Never an alert: measured from tenant zero's created_at.
    await worker.freeze(created + dt.timedelta(seconds=86400))
    await step_intake_stale(worker.ctx)
    assert worker.notices() == []
    await worker.freeze(created + dt.timedelta(seconds=86401))
    await step_intake_stale(worker.ctx)
    await step_intake_stale(worker.ctx)
    assert worker.notices() == [STALE.format("24h 00m")]

    # An accepted alert ends the period; the next stale period gets its own notice.
    response = await machine.post(load_alert("selftest_101470.json"))
    assert response.status_code == 202
    # Frozen time ran ahead of the clock the machine stamps with: place the alert after the
    # notice, where it falls in real time.
    received = created + dt.timedelta(seconds=90000)
    worker.execute("UPDATE reflex.alerts SET received_at = %s", (received,))
    await worker.freeze(received + dt.timedelta(seconds=3600))
    await step_intake_stale(worker.ctx)
    assert len(worker.notices()) == 1
    await worker.freeze(received + dt.timedelta(seconds=90061))
    await step_intake_stale(worker.ctx)
    await step_intake_stale(worker.ctx)
    assert worker.notices()[1:] == [STALE.format("25h 01m")]


def _write_status(worker, **fields) -> None:
    path = worker.paths.worker_backup_status_file
    status = {"last_started_on": None, "started_at": None, "finished_at": None, "ok": None,
              "error": None, "file": None, "bytes": None, "sha256": None,
              "ledger_head_seq": None}
    status.update(fields)
    path.write_text(json.dumps(status), encoding="utf-8")


async def test_backup_status_copied_and_failure_noticed_once_per_day(worker):
    now = worker.db_now()
    _write_status(worker, ok=True, finished_at=now.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                  ledger_head_seq=0)
    await worker.freeze(now)
    await step_backup_status(worker.ctx)
    assert worker.setting("last_backup")["ok"] is True
    assert last_backup_at({"last_backup": worker.setting("last_backup")}) is not None
    assert worker.notices() == []

    # AT-026 shape: a forced failure; the next tick queues the notice, once per 24 h.
    _write_status(worker, ok=False, error="cannot create reflex-x.dump.age.part: Read-only")
    await step_backup_status(worker.ctx)
    await step_backup_status(worker.ctx)
    assert worker.setting("last_backup")["ok"] is False
    assert worker.notices() == [
        "Reflex notice: backup older than 26 h or last run failed (last run failed: cannot"
        " create reflex-x.dump.age.part: Read-only)."]
    await worker.freeze(now + dt.timedelta(hours=23))
    await step_backup_status(worker.ctx)
    assert len(worker.notices()) == 1
    await worker.freeze(now + dt.timedelta(hours=24, seconds=1))
    await step_backup_status(worker.ctx)
    assert len(worker.notices()) == 2


async def test_backup_stale_without_any_backup(worker):
    created = worker.query("SELECT created_at FROM reflex.tenants WHERE slug = 'tenant0'")[0][0]
    await worker.freeze(created + dt.timedelta(hours=25))
    await step_backup_status(worker.ctx)
    assert worker.notices() == []
    await worker.freeze(created + dt.timedelta(hours=26, seconds=1))
    await step_backup_status(worker.ctx)
    assert worker.notices() == [
        "Reflex notice: backup older than 26 h or last run failed (no backup since startup)."]
    assert worker.setting("last_backup") is None


async def test_unreadable_status_file_is_ignored(worker):
    worker.paths.worker_backup_status_file.write_text("{not json", encoding="utf-8")
    await step_backup_status(worker.ctx)
    assert worker.setting("last_backup") is None
