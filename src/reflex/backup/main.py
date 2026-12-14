"""``reflex-backup``: encrypted daily dumps (spec 12.3, 12.4) [REQ-OPS-004, REQ-OPS-005,
REQ-CISO-037].

A long-running loop, so no host cron or timer exists:

1. Every 30 s it touches its heartbeat and checks whether today's 02:30 UTC run
   is due and not yet started (``backup-status.json`` ``last_started_on``).
2. Run: ``pg_dump --format=custom --no-owner`` as ``reflex_app`` (password
   through a mode-0600 ``PGPASSFILE`` in the temporary directory, removed
   afterwards) piped to ``age -R <recipient file>``, streamed through SHA-256
   into ``reflex-<YYYYMMDDTHHMMSSZ>.dump.age.part``, ``fsync``-ed and renamed to
   ``.dump.age``; the file must start with the ``age-encryption.org/v1``
   header `[REQ-CISO-037]`.
3. Retention: ``reflex-*.dump.age`` files older than 14 days are deleted,
   never the newest.
4. The status file (atomic rename) ``{"last_started_on", "started_at",
   "finished_at", "ok", "error", "file", "bytes", "sha256",
   "ledger_head_seq"}``; ``ledger_head_seq`` is read in a ``REPEATABLE READ``
   snapshot before the dump starts, a lower bound for the restore test's
   comparison `[REQ-OPS-005]`.

``python -m reflex.backup.main --run-once [--out-dir DIR]`` performs steps 2
to 4 at once, ignoring the 02:30 check and leaving ``last_started_on``
unchanged, and exits 0 on success, 1 on failure; ``--out-dir`` replaces the
backup directory for that run only (AT-026 forces the failure case with a
read-only directory). The worker tick copies the status file into
``settings.last_backup`` (:mod:`reflex.worker.scheduler`).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import logging
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import psycopg

from reflex import logs
from reflex.config import (
    RuntimePaths,
    Settings,
    load_backup_secrets,
    load_or_exit,
    load_runtime_paths,
    load_settings,
)
from reflex.constants import (
    AGE_HEADER,
    BACKUP_DAILY_AT,
    BACKUP_KEEP_DAYS,
    BACKUP_LOOP_INTERVAL_S,
    BACKUP_STATUS_FILE,
)
from reflex.db.pool import APP_ROLE, CONNECT_TIMEOUT_S, conninfo
from reflex.ledger.canonical import format_timestamp
from reflex.worker.heartbeat import touch

log = logging.getLogger("reflex.backup")

SERVICE_NAME: Final = "reflex-backup"
EX_OK: Final = 0
EX_FAILED: Final = 1
CHUNK: Final = 1024 * 1024
ERROR_MAX: Final = 200
DUMP_RE: Final = re.compile(r"reflex-([0-9]{8}T[0-9]{6}Z)\.dump\.age")
STAMP_FORMAT: Final = "%Y%m%dT%H%M%SZ"
STATUS_FIELDS: Final = ("last_started_on", "started_at", "finished_at", "ok", "error", "file",
                        "bytes", "sha256", "ledger_head_seq")
_HEAD_SQL: Final = (
    "SELECT seq FROM reflex.ledger_head WHERE id = '00000000-0000-4000-8000-00000000c0de'"
)


def _daily_at() -> dt.time:
    hours, minutes = BACKUP_DAILY_AT.split(":")
    return dt.time(int(hours), int(minutes))


class BackupError(RuntimeError):
    """A step of the run failed; the message is short and never holds a secret."""


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


# --------------------------------------------------------------------------
# Status file
# --------------------------------------------------------------------------
def read_status(status_dir: Path) -> dict[str, Any]:
    """The current status file, or an empty status when there is none (or it is unreadable)."""
    try:
        value = json.loads((status_dir / BACKUP_STATUS_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def write_status(status_dir: Path, status: dict[str, Any]) -> None:
    """Write the status file atomically (temporary file, ``fsync``, rename)."""
    body = {name: status.get(name) for name in STATUS_FIELDS}
    path = status_dir / BACKUP_STATUS_FILE
    fd, tmp = tempfile.mkstemp(prefix=".backup-status.", dir=status_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(body, fh, separators=(",", ":"))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def is_due(now: dt.datetime, status: dict[str, Any]) -> bool:
    """Today's 02:30 UTC run is due and has not been started yet."""
    now = now.astimezone(dt.UTC)
    return now.time() >= _daily_at() and status.get("last_started_on") != now.date().isoformat()


# --------------------------------------------------------------------------
# One run
# --------------------------------------------------------------------------
def _pgpass_line(settings: Settings, password: str) -> str:
    def esc(value: str) -> str:
        return value.replace("\\", "\\\\").replace(":", "\\:")

    return ":".join(esc(v) for v in (settings.db_host, str(settings.db_port), settings.db_name,
                                     APP_ROLE, password)) + "\n"


def _first_line(data: bytes) -> str:
    text = data.decode("utf-8", "replace").strip().splitlines()
    return logs.redact(text[0][:ERROR_MAX]) if text else ""


def read_head_seq(settings: Settings, password: str) -> int:
    """``ledger_head.seq`` in a ``REPEATABLE READ`` snapshot taken before the dump."""
    with psycopg.connect(conninfo(settings, password=password,
                                  application_name=SERVICE_NAME)) as conn:
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        row = conn.execute(_HEAD_SQL).fetchone()
        conn.rollback()
    if row is None:
        raise BackupError("ledger_head missing")
    return int(row[0])


def prune(out_dir: Path, now: dt.datetime, keep_days: int = BACKUP_KEEP_DAYS) -> list[str]:
    """Delete ``reflex-*.dump.age`` older than ``keep_days``, never the newest; return names."""
    dumps = []
    for entry in out_dir.iterdir():
        match = DUMP_RE.fullmatch(entry.name)
        if match is None or not entry.is_file():
            continue
        stamp = dt.datetime.strptime(match.group(1), STAMP_FORMAT).replace(tzinfo=dt.UTC)
        dumps.append((stamp, entry))
    dumps.sort()
    removed = []
    for stamp, entry in dumps[:-1]:
        if now - stamp > dt.timedelta(days=keep_days):
            entry.unlink()
            removed.append(entry.name)
    return removed


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class DumpResult:
    file: Path
    bytes: int
    sha256: str


def dump_encrypted(settings: Settings, paths: RuntimePaths, password: str, out_dir: Path,
                   now: dt.datetime) -> DumpResult:
    """Steps 2: ``pg_dump | age`` streamed into ``.part``, ``fsync``, rename."""
    final = out_dir / f"reflex-{now.strftime(STAMP_FORMAT)}.dump.age"
    part = final.with_name(final.name + ".part")
    dsn = (f"--dbname=postgresql://{APP_ROLE}@{settings.db_host}:{settings.db_port}"
           f"/{settings.db_name}")
    pass_fd, pass_path = tempfile.mkstemp(prefix="reflex-pgpass-")
    try:
        os.fchmod(pass_fd, 0o600)
        with os.fdopen(pass_fd, "w", encoding="utf-8") as fh:
            fh.write(_pgpass_line(settings, password))
        env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
        env.update(PGPASSFILE=pass_path, PGCONNECT_TIMEOUT=str(CONNECT_TIMEOUT_S))
        try:
            out_fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except OSError as exc:
            raise BackupError(f"cannot create {part.name}: {exc.strerror or type(exc).__name__}"
                              ) from None
        hasher, size = hashlib.sha256(), 0
        try:
            with tempfile.TemporaryFile() as dump_err, tempfile.TemporaryFile() as age_err:
                try:
                    dump = subprocess.Popen(
                        [paths.pg_dump, "--format=custom", "--no-owner", dsn],
                        stdout=subprocess.PIPE, stderr=dump_err, stdin=subprocess.DEVNULL,
                        env=env)
                except OSError as exc:
                    raise BackupError(f"cannot start pg_dump: {type(exc).__name__}") from None
                try:
                    age = subprocess.Popen(
                        [paths.age, "-R", str(paths.backup_recipient_file)],
                        stdin=dump.stdout, stdout=subprocess.PIPE, stderr=age_err, env=env)
                except OSError as exc:
                    dump.kill()
                    dump.wait()
                    raise BackupError(f"cannot start age: {type(exc).__name__}") from None
                assert dump.stdout is not None and age.stdout is not None
                dump.stdout.close()  # age owns the pipe now; pg_dump sees SIGPIPE if age dies
                while chunk := age.stdout.read(CHUNK):
                    hasher.update(chunk)
                    size += len(chunk)
                    view = memoryview(chunk)
                    while view:
                        view = view[os.write(out_fd, view):]
                age.stdout.close()
                age_rc, dump_rc = age.wait(), dump.wait()
                if dump_rc != 0:
                    dump_err.seek(0)
                    raise BackupError(f"pg_dump exit {dump_rc}: {_first_line(dump_err.read())}")
                if age_rc != 0:
                    age_err.seek(0)
                    raise BackupError(f"age exit {age_rc}: {_first_line(age_err.read())}")
            os.fsync(out_fd)
        finally:
            os.close(out_fd)
        with open(part, "rb") as fh:
            if not fh.read(len(AGE_HEADER)) == AGE_HEADER:
                raise BackupError("output does not start with the age header")
        os.replace(part, final)
        _fsync_dir(out_dir)
        return DumpResult(final, size, hasher.hexdigest())
    except BaseException:
        part.unlink(missing_ok=True)
        raise
    finally:
        Path(pass_path).unlink(missing_ok=True)


class BackupService:
    """The 12.3 loop and the single run it performs."""

    def __init__(self, settings: Settings, paths: RuntimePaths, *, password: str,
                 clock: Callable[[], dt.datetime] = utcnow,
                 interval: float = BACKUP_LOOP_INTERVAL_S) -> None:
        self.settings = settings
        self.paths = paths
        self.password = password
        self.clock = clock
        self.interval = interval

    def run_once(self, *, out_dir: Path | None = None, scheduled: bool = False
                 ) -> dict[str, Any]:
        """Steps 2 to 4; returns the status written. ``scheduled`` sets ``last_started_on``."""
        status_dir = self.paths.backup_status_dir
        previous = read_status(status_dir)
        started = self.clock().astimezone(dt.UTC)
        status: dict[str, Any] = {
            "last_started_on": started.date().isoformat() if scheduled
            else previous.get("last_started_on"),
            "started_at": format_timestamp(started),
            "finished_at": None, "ok": False, "error": None, "file": None, "bytes": None,
            "sha256": None, "ledger_head_seq": None,
        }
        if scheduled:
            # Recorded first, so a crash mid-run does not start the same day's run again.
            write_status(status_dir, {**previous, "last_started_on": status["last_started_on"]})
        target = out_dir or self.paths.backup_dir
        try:
            status["ledger_head_seq"] = read_head_seq(self.settings, self.password)
            result = dump_encrypted(self.settings, self.paths, self.password, target, started)
            status.update(ok=True, file=str(result.file), bytes=result.bytes,
                          sha256=result.sha256)
            removed = prune(target, started)
            if removed:
                logs.log_event(log, "backup_pruned", logging.INFO, count=len(removed))
        except (BackupError, psycopg.Error, OSError) as exc:
            detail = str(exc) if isinstance(exc, BackupError) else type(exc).__name__
            status.update(ok=False, error=logs.redact(detail)[:ERROR_MAX], file=None,
                          bytes=None, sha256=None)
        status["finished_at"] = format_timestamp(self.clock())
        write_status(status_dir, status)
        if status["ok"]:
            logs.log_event(log, "backup_done", logging.INFO, bytes=status["bytes"],
                           ledger_head_seq=status["ledger_head_seq"])
        else:
            logs.log_event(log, "backup_failed", logging.ERROR, error=status["error"])
        return status

    def loop(self, stop: threading.Event) -> None:
        """Every 30 s: heartbeat, then the 02:30 run if due (the run keeps the heartbeat)."""
        while not stop.is_set():
            touch(self.paths.heartbeat_file)
            if is_due(self.clock(), read_status(self.paths.backup_status_dir)):
                runner = threading.Thread(target=self.run_once, kwargs={"scheduled": True},
                                          name="backup-run", daemon=True)
                runner.start()
                while runner.is_alive():
                    touch(self.paths.heartbeat_file)
                    runner.join(self.interval)
            stop.wait(self.interval)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="reflex-backup", description="Reflex backups (12.3)")
    parser.add_argument("--run-once", action="store_true",
                        help="dump now, ignoring the 02:30 schedule; exit 0 ok, 1 failed")
    parser.add_argument("--out-dir", type=Path, metavar="DIR",
                        help="write this run's dump here instead of the backup directory")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Console script ``reflex-backup`` and ``python -m reflex.backup.main``."""
    args = build_parser().parse_args(argv)
    if args.out_dir is not None and not args.run_once:
        build_parser().error("--out-dir needs --run-once")
    logs.configure(SERVICE_NAME)
    settings = load_or_exit(load_settings)
    secrets = load_or_exit(load_backup_secrets, settings)
    paths = load_or_exit(load_runtime_paths)
    service = BackupService(settings, paths, password=secrets.db_app_password)
    if args.run_once:
        return EX_OK if service.run_once(out_dir=args.out_dir)["ok"] else EX_FAILED
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    service.loop(stop)
    return EX_OK


if __name__ == "__main__":
    sys.exit(main())
