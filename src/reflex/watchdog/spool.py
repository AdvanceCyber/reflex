"""The host watchdog's ledger spool — standard library only (host module).

The watchdog cannot rely on the database being up, so every ledger event it
produces is first appended here, one JSON object per line, ``fsync``-ed,
in a root-owned ``0600`` file under the ``0700`` state directory. Each event
carries ``event_id`` (a UUID, also its payload ``event_id``): the idempotency
key the ``reflex watchdog sync`` command uses so a flush can be repeated any
number of times without a duplicate (index ``ledger_watchdog_event_id_uq``).

A line leaves the spool only after the sync command reported its
``event_id`` as appended or already present. Lines the command rejected (or
that do not parse) move to ``spool.rejected.jsonl``: kept for inspection,
never silently dropped, never retried forever.
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Final

from reflex.watchdog.state import atomic_write

MAX_BATCH: Final = 500


def new_event(event_type: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    """A spool record; ``payload.event_id`` is set to the record's ``event_id``."""
    event_id = str(uuid.uuid4())
    return {"event_id": event_id, "event_type": event_type,
            "payload": {**payload, "event_id": event_id}}


class Spool:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.rejected_path = path.with_name(path.stem + ".rejected.jsonl")

    def append(self, events: Iterable[Mapping[str, Any]]) -> int:
        lines = [json.dumps(dict(e), separators=(",", ":"), sort_keys=True) + "\n"
                 for e in events]
        if not lines:
            return 0
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, "".join(lines).encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        return len(lines)

    def _raw_lines(self) -> list[str]:
        try:
            return self.path.read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return []

    def read(self) -> list[dict[str, Any]]:
        """Every parseable record (unparseable lines are moved to the rejected file)."""
        good, bad = [], []
        for line in self._raw_lines():
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except ValueError:
                bad.append(line)
                continue
            if isinstance(record, dict) and isinstance(record.get("event_id"), str):
                good.append(record)
            else:
                bad.append(line)
        if bad:
            self._reject_lines(bad, "unparseable")
            self._rewrite(good)
        return good

    def pending(self) -> int:
        return sum(1 for line in self._raw_lines() if line.strip())

    def _rewrite(self, records: list[dict[str, Any]]) -> None:
        text = "".join(json.dumps(r, separators=(",", ":"), sort_keys=True) + "\n"
                       for r in records)
        atomic_write(self.path, text, 0o600)

    def _reject_lines(self, lines: list[str], why: str) -> None:
        fd = os.open(self.rejected_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
                     0o600)
        try:
            for line in lines:
                os.write(fd, (json.dumps({"why": why, "line": line}) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)

    def settle(self, done_ids: Iterable[str], rejected: Mapping[str, str]) -> int:
        """Drop flushed records, move rejected ones aside; returns how many remain."""
        done = set(done_ids)
        keep, gone = [], []
        for record in self.read():
            eid = record["event_id"]
            if eid in rejected:
                gone.append((record, rejected[eid]))
            elif eid not in done:
                keep.append(record)
        for record, why in gone:
            self._reject_lines([json.dumps(record, sort_keys=True)], why)
        if done or gone:
            self._rewrite(keep)
        return len(keep)
