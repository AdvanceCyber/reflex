#!/usr/bin/env python3
"""export-alerts.py: level >= 10 alerts (or rule 101471 anchors) of a window from the Wazuh host's alert logs.

[REQ-OPS-008, REQ-CISO-006, REQ-CISO-022] Spec 12.6, 12.7, 13.9.

Installed to /opt/reflex-ops/ and run by the operator as root on the Wazuh host (standard library only, ``python3 -I``):

    export-alerts.py --from <iso> --to <iso>              # for `reflex reconcile --ids`
    export-alerts.py --anchors --from <iso> --to <iso>    # for `reflex ledger verify --anchors`

Input: the manager's ``alerts/alerts.json`` and the rotated ``alerts/<YYYY>/<Mon>/ossec-alerts-<DD>.json.gz``
day files (and their ``-<NNN>`` size parts) covering the window, under the host-side source of the
manager's /var/ossec/logs (P-02.1). The manager rotates at its local midnight; its time zone is UTC
(P-02.3), so a UTC calendar day is a rotation day.

Output (one file under --out-dir, ``root:root 0640``, path and line count printed):
  * default: JSON lines ``{"id","rule_id","level","timestamp"}`` for every alert with
    ``rule.level >= 10`` whose own ``timestamp`` lies in ``[from, to - 120 s]``;
  * ``--anchors``: the ``reflex-anchor seq=<n> hash=<hex> at=<iso>`` line (``full_log``) of every
    rule 101471 alert whose ``timestamp`` lies in ``[from, to]``.

Exit 1 when a rotated day file the window needs is missing, or when any line of a file read fails to
parse; 64 on bad arguments. No alert content other than the output fields is ever printed.
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import gzip
import json
import os
import re
import sys

DEFAULT_LOGS = "/var/lib/docker/volumes/single-node_wazuh_logs/_data"   # P-02.1 host path
DEFAULT_OUT = "/opt/reflex-ops/out"
MIN_LEVEL = 10
DELIVERY_LAG_S = 120
ANCHOR_RULE = "101471"
ANCHOR_RE = re.compile(r"^reflex-anchor seq=(0|[1-9][0-9]{0,15}) hash=[0-9a-f]{64} at=\S+$")
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:?\d{2})$")


class ExportError(Exception):
    """A covering file is missing or a line does not parse (exit 1)."""


def parse_iso(value: str) -> dt.datetime:
    """An ISO 8601 instant with an explicit offset (``Z`` or ``+HH:MM``)."""
    if not ISO_RE.match(value):
        raise ValueError(f"not an ISO 8601 instant with offset: {value!r}")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    if re.search(r"[+-]\d{4}$", text):
        text = text[:-2] + ":" + text[-2:]
    return dt.datetime.fromisoformat(text).astimezone(dt.timezone.utc)


def parse_alert_ts(value: object) -> dt.datetime:
    """The alert ``timestamp`` field, e.g. ``2026-12-13T23:57:36.414+0000``."""
    if not isinstance(value, str):
        raise ValueError("timestamp is not a string")
    return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(dt.timezone.utc)


def day_files(logs: str, day: dt.date) -> list[str]:
    base = os.path.join(logs, "alerts", str(day.year), MONTHS[day.month - 1])
    stem = f"ossec-alerts-{day.day:02d}"
    files = glob.glob(os.path.join(base, stem + ".json.gz"))
    files += sorted(glob.glob(os.path.join(base, stem + "-[0-9][0-9][0-9].json.gz")))
    return files


def read_lines(path: str):
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rt", encoding="utf-8") as fh:
            for number, line in enumerate(fh, 1):
                if line.strip():
                    yield number, line
    except (OSError, EOFError, UnicodeDecodeError) as exc:
        raise ExportError(f"{path}: unreadable ({exc.__class__.__name__})") from None


def current_day(path: str, now: dt.datetime) -> dt.date:
    """The day alerts.json covers: its first alert's day, or today when it is empty."""
    for number, line in read_lines(path):
        try:
            return parse_alert_ts(json.loads(line).get("timestamp")).date()
        except (ValueError, AttributeError):
            raise ExportError(f"{path}: line {number} does not parse") from None
    return now.date()


def covering_files(logs: str, start: dt.datetime, end: dt.datetime, now: dt.datetime) -> list[str]:
    live = os.path.join(logs, "alerts", "alerts.json")
    if not os.path.isfile(live):
        raise ExportError(f"{live}: missing")
    today = current_day(live, now)
    files = []
    day = start.date()
    while day <= end.date():
        if day < today:
            found = day_files(logs, day)
            if not found:
                raise ExportError(f"rotated alert file for {day.isoformat()} is missing")
            files += found
        day += dt.timedelta(days=1)
    if end.date() >= today:
        files.append(live)
    return files


def export(logs: str, start: dt.datetime, end: dt.datetime, anchors: bool,
           now: dt.datetime) -> list[str]:
    stop = end if anchors else end - dt.timedelta(seconds=DELIVERY_LAG_S)
    rows: list[tuple[dt.datetime, str]] = []
    seen: set[str] = set()
    for path in covering_files(logs, start, end, now):
        for number, line in read_lines(path):
            try:
                alert = json.loads(line)
                rule = alert["rule"]
                level, rule_id, alert_id = rule["level"], rule["id"], alert["id"]
                when = parse_alert_ts(alert["timestamp"])
                if not (isinstance(level, int) and isinstance(rule_id, str)
                        and isinstance(alert_id, str)):
                    raise ValueError("field types")
            except (ValueError, KeyError, TypeError):
                raise ExportError(f"{path}: line {number} does not parse") from None
            if not start <= when <= stop or alert_id in seen:
                continue
            if anchors:
                if rule_id != ANCHOR_RULE:
                    continue
                full_log = alert.get("full_log")
                if not isinstance(full_log, str) or not ANCHOR_RE.match(full_log.strip()):
                    raise ExportError(f"{path}: line {number}: rule {ANCHOR_RULE} without an anchor line")
                out = full_log.strip()
            else:
                if level < MIN_LEVEL:
                    continue
                out = json.dumps({"id": alert_id, "rule_id": rule_id, "level": level,
                                  "timestamp": alert["timestamp"]}, separators=(",", ":"))
            seen.add(alert_id)
            rows.append((when, out))
    rows.sort(key=lambda r: r[0])
    return [r[1] for r in rows]


def write_output(out_dir: str, kind: str, lines: list[str], now: dt.datetime) -> str:
    os.makedirs(out_dir, mode=0o750, exist_ok=True)
    stem = os.path.join(out_dir, f"{kind}-{now.strftime('%Y%m%dT%H%M%SZ')}")
    ext = "txt" if kind == "anchors" else "jsonl"
    for n in range(100):
        path = f"{stem}{'-' + str(n) if n else ''}.{ext}"
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
            break
        except FileExistsError:
            continue
    else:
        raise ExportError(f"cannot create a fresh output file under {out_dir}")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("".join(line + "\n" for line in lines))
    return path


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="export level>=10 alerts or 101471 anchors (12.6)")
    parser.add_argument("--from", dest="start", required=True)
    parser.add_argument("--to", dest="end", required=True)
    parser.add_argument("--anchors", action="store_true")
    parser.add_argument("--logs-dir", default=DEFAULT_LOGS)
    parser.add_argument("--out-dir", default=DEFAULT_OUT)
    try:
        args = parser.parse_args(argv)
        start, end = parse_iso(args.start), parse_iso(args.end)
        if end <= start:
            raise ValueError("--to must be later than --from")
    except SystemExit as exc:
        return 64 if exc.code else 0
    except ValueError as exc:
        print(f"export-alerts: {exc}", file=sys.stderr)
        return 64
    now = dt.datetime.now(dt.timezone.utc)
    try:
        lines = export(args.logs_dir, start, end, args.anchors, now)
        path = write_output(args.out_dir, "anchors" if args.anchors else "alerts", lines, now)
    except ExportError as exc:
        print(f"export-alerts: {exc}", file=sys.stderr)
        return 1
    print(f"{path} {len(lines)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
