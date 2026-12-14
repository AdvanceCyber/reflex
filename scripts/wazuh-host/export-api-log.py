#!/usr/bin/env python3
"""export-api-log.py: the reflex-n8n ``PUT /active-response`` calls of a window, from the Wazuh api.log.

[REQ-CISO-006, REQ-OPS-008] Spec 12.6, 13.9.

Installed to /opt/reflex-ops/ and run by the operator as root on the Wazuh host (standard library only, ``python3 -I``):

    export-api-log.py --from <iso> --to <iso>

Input: the manager's ``api.log`` and the rotated ``api/<YYYY>/<Mon>/api.log-<DD>.gz`` day files covering the
window (host-side source of /var/ossec/logs, P-02.1). Line format (Wazuh 4.14.11 plain API log, captured from
a throwaway 4.14.11 manager at WP-19; the manager's local time is UTC, P-02.3):

    2026/12/13 23:56:57 INFO: reflex-n8n 127.0.0.1 "PUT /active-response" with parameters
        {"agents_list": "002"} and body {...} done in 0.011s: 200          (one line)

Output (one file under --out-dir, ``root:root 0640``; path and line count printed): JSON lines
``{"ts","user","method","path","status","agents_list"}`` for user ``reflex-n8n`` and
``PUT /active-response`` with ``ts`` in ``[from, to]`` (``YYYY-MM-DDTHH:MM:SSZ``).

Exit 1 on a line that mentions ``reflex-n8n`` and does not parse, or when a rotated day file the window
needs is missing (a missing day would hide calls from reconcile-actions); 64 on bad arguments. Request
bodies are parsed only to find the end of the line; nothing from them is written.
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import os
import re
import sys

DEFAULT_LOGS = "/var/lib/docker/volumes/single-node_wazuh_logs/_data"   # P-02.1 host path
DEFAULT_OUT = "/opt/reflex-ops/out"
USER = "reflex-n8n"
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
HEAD_RE = re.compile(r'^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) [A-Z]+: (\S+) (\S+) "([A-Z]+) (\S+)" '
                     r"with parameters ")
TAIL_RE = re.compile(r"^ done in [0-9.]+s: ([0-9]{3})$")
ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:?\d{2})$")
_DECODER = json.JSONDecoder()


class ExportError(Exception):
    """A missing covering file or an unparseable reflex-n8n line (exit 1)."""


def parse_iso(value: str) -> dt.datetime:
    if not ISO_RE.match(value):
        raise ValueError(f"not an ISO 8601 instant with offset: {value!r}")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    if re.search(r"[+-]\d{4}$", text):
        text = text[:-2] + ":" + text[-2:]
    return dt.datetime.fromisoformat(text).astimezone(dt.timezone.utc)


def parse_line(line: str):
    """(ts, user, method, path, parameters, status) of one request line, or None if it is not one."""
    head = HEAD_RE.match(line)
    if not head:
        return None
    pos = head.end()
    params, pos = _DECODER.raw_decode(line, pos)
    if not line.startswith(" and body ", pos):
        raise ValueError("no body")
    _body, pos = _DECODER.raw_decode(line, pos + len(" and body "))
    tail = TAIL_RE.match(line[pos:])
    if not tail or not isinstance(params, dict):
        raise ValueError("no status")
    when = dt.datetime.strptime(head.group(1), "%Y/%m/%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
    return when, head.group(2), head.group(4), head.group(5), params, int(tail.group(1))


def day_file(logs: str, day: dt.date) -> str | None:
    base = os.path.join(logs, "api", str(day.year), MONTHS[day.month - 1])
    # 4.14.11 rotates api.log at the first request after local midnight to api.log-<DD>.gz
    # (observed on a throwaway 4.14.11 manager at WP-19).
    for name in (f"api.log-{day.day:02d}.gz", f"api.log-{day.day:02d}"):
        if os.path.isfile(os.path.join(base, name)):
            return os.path.join(base, name)
    return None


def read_lines(path: str):
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            for number, line in enumerate(fh, 1):
                yield number, line.rstrip("\n")
    except (OSError, EOFError) as exc:
        raise ExportError(f"{path}: unreadable ({exc.__class__.__name__})") from None


def live_day(path: str, now: dt.datetime) -> dt.date:
    for _number, line in read_lines(path):
        m = re.match(r"^(\d{4}/\d{2}/\d{2}) ", line)
        if m:
            try:
                return dt.datetime.strptime(m.group(1), "%Y/%m/%d").date()
            except ValueError:
                continue
    return now.date()


def covering_files(logs: str, start: dt.datetime, end: dt.datetime, now: dt.datetime) -> list[str]:
    live = os.path.join(logs, "api.log")
    if not os.path.isfile(live):
        raise ExportError(f"{live}: missing")
    today = live_day(live, now)
    files = []
    day = start.date()
    while day <= end.date():
        if day < today:
            found = day_file(logs, day)
            if found is None:
                raise ExportError(f"rotated api log for {day.isoformat()} is missing")
            files.append(found)
        day += dt.timedelta(days=1)
    if end.date() >= today:
        files.append(live)
    return files


def export(logs: str, start: dt.datetime, end: dt.datetime, now: dt.datetime) -> list[str]:
    rows: list[tuple[dt.datetime, str]] = []
    for path in covering_files(logs, start, end, now):
        for number, line in read_lines(path):
            mentions = USER in line
            try:
                parsed = parse_line(line)
            except ValueError:
                parsed = None
                if mentions:
                    raise ExportError(f"{path}: line {number}: {USER} line does not parse") from None
            if parsed is None:
                if mentions and not HEAD_RE.match(line):
                    raise ExportError(f"{path}: line {number}: {USER} line does not parse")
                continue
            when, user, method, req_path, params, status = parsed
            if user != USER or method != "PUT" or req_path != "/active-response":
                continue
            if not start <= when <= end:
                continue
            agents = params.get("agents_list", "")
            rows.append((when, json.dumps({"ts": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "user": user,
                                           "method": method, "path": req_path, "status": status,
                                           "agents_list": str(agents)}, separators=(",", ":"))))
    rows.sort(key=lambda r: r[0])
    return [r[1] for r in rows]


def write_output(out_dir: str, lines: list[str], now: dt.datetime) -> str:
    os.makedirs(out_dir, mode=0o750, exist_ok=True)
    stem = os.path.join(out_dir, f"api-calls-{now.strftime('%Y%m%dT%H%M%SZ')}")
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
    parser = argparse.ArgumentParser(description="export reflex-n8n PUT /active-response calls (12.6)")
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
        print(f"export-api-log: {exc}", file=sys.stderr)
        return 64
    now = dt.datetime.now(dt.timezone.utc)
    try:
        lines = export(args.logs_dir, start, end, now)
        path = write_output(args.out_dir, lines, now)
    except ExportError as exc:
        print(f"export-api-log: {exc}", file=sys.stderr)
        return 1
    print(f"{path} {len(lines)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
