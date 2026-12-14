#!/usr/bin/env python3
"""logtest-assert.py: scripted wazuh-logtest assertions for rules 101470 and 101471 (spec 8.6, 12.7, QA G-15).

[REQ-WAZ-007, REQ-TEST-003, REQ-CISO-022]

Installed to /opt/reflex-ops/ and run as root on the Wazuh host (standard library only):

    python3 -I /opt/reflex-ops/logtest-assert.py /opt/reflex-ops/cases-101470.json [--transcript FILE]

Each case of the file (``{"name","location","log","expect_rule","expect_level"}``) is fed to its own
``wazuh-logtest -l <location>`` session through ``docker exec -i <manager container>``, with the log line
on stdin (never interpolated into a shell). The phase 3 block of the output gives the matched rule's
``id:`` and ``level:``. A positive case (``expect_rule`` set) passes when that rule fired at
``expect_level``; a negative case (``expect_rule`` null) passes when none of the file's positive rule IDs
fired. The full transcript goes to stdout (and to ``--transcript`` when given) for the AT-010 / AT-082
evidence. Exit 0 when every case passes, 1 on any difference, 64 on a bad case file or arguments.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from typing import Any

DEFAULT_CONTAINER = "single-node-wazuh.manager-1"   # P-02.1
LOGTEST = "/var/ossec/bin/wazuh-logtest"
CASE_KEYS = {"name", "location", "log", "expect_rule", "expect_level"}
PHASE3 = "**Phase 3: Completed filtering (rules)."
FIELD_RE = re.compile(r"^\s*(id|level):\s*'([^']*)'\s*$")
LOCATION_RE = re.compile(r"^[\x21-\x7e][\x20-\x7e]{0,254}$")
TIMEOUT_S = 60


class CaseError(Exception):
    """The case file is unusable (exit 64)."""


def load_cases(path: str) -> list[dict[str, Any]]:
    try:
        with open(path, encoding="utf-8") as fh:
            cases = json.load(fh)
    except (OSError, ValueError) as exc:
        raise CaseError(f"{path}: unreadable case file ({exc.__class__.__name__})") from None
    if not isinstance(cases, list) or not cases:
        raise CaseError(f"{path}: must be a non-empty JSON list")
    for i, case in enumerate(cases):
        if not isinstance(case, dict) or set(case) != CASE_KEYS:
            raise CaseError(f"{path}: case {i} must have exactly the keys {sorted(CASE_KEYS)}")
        if not isinstance(case["name"], str) or not case["name"]:
            raise CaseError(f"{path}: case {i} has no name")
        if not isinstance(case["location"], str) or not LOCATION_RE.match(case["location"]):
            raise CaseError(f"{path}: case {i} location is not printable ASCII")
        if not isinstance(case["log"], str) or not case["log"] or "\n" in case["log"]:
            raise CaseError(f"{path}: case {i} log must be one non-empty line")
        rule, level = case["expect_rule"], case["expect_level"]
        if rule is None:
            if level is not None:
                raise CaseError(f"{path}: case {i} is negative but sets expect_level")
        elif not (isinstance(rule, str) and rule.isdigit()
                  and isinstance(level, int) and not isinstance(level, bool) and 0 <= level <= 16):
            raise CaseError(f"{path}: case {i} expect_rule/expect_level malformed")
    if not any(c["expect_rule"] is not None for c in cases):
        raise CaseError(f"{path}: no positive case, so a negative case has nothing to assert")
    return cases


def parse_phase3(output: str) -> tuple[str | None, int | None]:
    """The rule ID and level reported in the phase 3 block, or (None, None) when no rule fired."""
    lines = output.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.strip() == PHASE3)
    except StopIteration:
        return None, None
    found: dict[str, str] = {}
    for line in lines[start + 1:]:
        if line.startswith("**"):
            break
        m = FIELD_RE.match(line)
        if m and m.group(1) not in found:
            found[m.group(1)] = m.group(2)
    rule = found.get("id")
    try:
        level = int(found["level"]) if "level" in found else None
    except ValueError:
        level = None
    return rule, level


def run_case(container: str, case: dict[str, Any]) -> tuple[str, int]:
    """One wazuh-logtest session; returns (transcript, exit status)."""
    try:
        done = subprocess.run(
            ["docker", "exec", "-i", container, LOGTEST, "-l", case["location"]],
            input=case["log"] + "\n", capture_output=True, text=True, timeout=TIMEOUT_S,
            check=False)
    except subprocess.TimeoutExpired:
        return "(wazuh-logtest timed out)", 124
    except OSError as exc:
        return f"(cannot run docker: {exc.__class__.__name__})", 127
    return done.stdout + done.stderr, done.returncode


def judge(case: dict[str, Any], rule: str | None, level: int | None,
          positives: set[str]) -> tuple[bool, str]:
    if case["expect_rule"] is not None:
        ok = rule == case["expect_rule"] and level == case["expect_level"]
        want = f"rule {case['expect_rule']} level {case['expect_level']}"
    else:
        ok = rule not in positives
        want = f"no rule in {sorted(positives)}"
    got = f"rule {rule} level {level}" if rule is not None else "no rule"
    return ok, f"expected {want}, got {got}"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("cases")
    parser.add_argument("--container", default=DEFAULT_CONTAINER)
    parser.add_argument("--transcript", help="also write the full transcript to this file")
    try:
        args = parser.parse_args(argv)
        cases = load_cases(args.cases)
    except SystemExit as exc:
        return 64 if exc.code else 0
    except CaseError as exc:
        print(f"logtest-assert: {exc}", file=sys.stderr)
        return 64
    positives = {c["expect_rule"] for c in cases if c["expect_rule"] is not None}
    out: list[str] = []
    failures = 0
    for case in cases:
        transcript, status = run_case(args.container, case)
        rule, level = parse_phase3(transcript)
        ok, why = judge(case, rule, level, positives)
        if status != 0:
            ok, why = False, f"wazuh-logtest exited {status}; {why}"
        failures += 0 if ok else 1
        out += [f"### case: {case['name']}", f"### wazuh-logtest -l '{case['location']}'",
                f"### input: {case['log']}", transcript.rstrip("\n"),
                f"### {'PASS' if ok else 'FAIL'}: {why}", ""]
    out.append(f"RESULT {'PASS' if failures == 0 else 'FAIL'} {len(cases) - failures} of "
               f"{len(cases)} cases as expected ({args.cases})")
    text = "\n".join(out) + "\n"
    sys.stdout.write(text)
    if args.transcript:
        with open(args.transcript, "w", encoding="utf-8") as fh:
            fh.write(text)
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
