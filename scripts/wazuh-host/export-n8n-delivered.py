#!/usr/bin/env python3
"""export-n8n-delivered.py: the custom-n8n "sent to n8n: 200" lines of a window, from integrations.log.

[REQ-OPS-008] Spec 12.6, 13.9.

Installed to /opt/reflex-ops/ and run by the operator as root on the Wazuh host (standard library only, ``python3 -I``):

    export-n8n-delivered.py --from <iso> --to <iso>

Input: the manager's ``integrations.log`` (host-side source of /var/ossec/logs, P-02.1) and its rotated
copies when present (``integrations.log.<n>``, optionally ``.gz``). The only accepted line format is the
one P-02.3 recorded on the Wazuh host (2026-12-13), with the manager's local time, which is UTC:

    2026/12/13 16:36:16 custom-n8n: Alert 150413 (level 11) sent to n8n: 200

Output (one file under --out-dir, ``root:root 0640``; path and line count printed): JSON lines
``{"rule_id","level","ts"}`` for every such line with status 200 whose timestamp lies in
``[from, to]``, ``ts`` as ``YYYY-MM-DDTHH:MM:SSZ``.

Exit 1 when a ``custom-n8n:`` line has an unparseable timestamp, or when a ``custom-n8n: Alert`` line
does not have the recorded form; 64 on bad arguments. Other integrations' lines are ignored.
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
TAG = " custom-n8n: "
LINE_RE = re.compile(r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) custom-n8n: (.*)$")
ALERT_RE = re.compile(r"^Alert ([0-9]{1,6}) \(level ([0-9]{1,2})\) sent to n8n: ([0-9]{3})$")
ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:?\d{2})$")


class ExportError(Exception):
    """An unparseable custom-n8n line (exit 1)."""


def parse_iso(value: str) -> dt.datetime:
    if not ISO_RE.match(value):
        raise ValueError(f"not an ISO 8601 instant with offset: {value!r}")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    if re.search(r"[+-]\d{4}$", text):
        text = text[:-2] + ":" + text[-2:]
    return dt.datetime.fromisoformat(text).astimezone(dt.timezone.utc)


def log_files(logs: str) -> list[str]:
    live = os.path.join(logs, "integrations.log")
    if not os.path.isfile(live):
        raise ExportError(f"{live}: missing")
    rotated = [p for p in glob.glob(live + ".*") if re.search(r"\.log\.\d+(\.gz)?$", p)]
    rotated.sort(key=lambda p: int(re.search(r"\.log\.(\d+)", p).group(1)), reverse=True)
    return rotated + [live]


def read_lines(path: str):
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            for number, line in enumerate(fh, 1):
                yield number, line.rstrip("\n")
    except (OSError, EOFError) as exc:
        raise ExportError(f"{path}: unreadable ({exc.__class__.__name__})") from None


def export(logs: str, start: dt.datetime, end: dt.datetime) -> list[str]:
    rows: list[tuple[dt.datetime, str]] = []
    for path in log_files(logs):
        for number, line in read_lines(path):
            if TAG not in line:
                continue
            m = LINE_RE.match(line)
            if not m:
                raise ExportError(f"{path}: line {number}: custom-n8n line without a timestamp")
            try:
                when = dt.datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S").replace(
                    tzinfo=dt.timezone.utc)
            except ValueError:
                raise ExportError(f"{path}: line {number}: unparseable timestamp") from None
            message = m.group(2)
            if not message.startswith("Alert "):
                continue
            alert = ALERT_RE.match(message)
            if not alert:
                raise ExportError(f"{path}: line {number}: custom-n8n Alert line not in the P-02.3 form")
            if alert.group(3) != "200" or not start <= when <= end:
                continue
            rows.append((when, json.dumps({"rule_id": alert.group(1), "level": int(alert.group(2)),
                                           "ts": when.strftime("%Y-%m-%dT%H:%M:%SZ")},
                                          separators=(",", ":"))))
    rows.sort(key=lambda r: r[0])
    return [r[1] for r in rows]


def write_output(out_dir: str, lines: list[str], now: dt.datetime) -> str:
    os.makedirs(out_dir, mode=0o750, exist_ok=True)
    stem = os.path.join(out_dir, f"n8n-delivered-{now.strftime('%Y%m%dT%H%M%SZ')}")
    for n in range(100):
        path = f"{stem}{'-' + str(n) if n else ''}.jsonl"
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
    parser = argparse.ArgumentParser(description="export custom-n8n delivered lines (12.6)")
    parser.add_argument("--from", dest="start", required=True)
    parser.add_argument("--to", dest="end", required=True)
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
        print(f"export-n8n-delivered: {exc}", file=sys.stderr)
        return 64
    now = dt.datetime.now(dt.timezone.utc)
    try:
        lines = export(args.logs_dir, start, end)
        path = write_output(args.out_dir, lines, now)
    except ExportError as exc:
        print(f"export-n8n-delivered: {exc}", file=sys.stderr)
        return 1
    print(f"{path} {len(lines)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
