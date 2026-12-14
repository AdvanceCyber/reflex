#!/usr/bin/env python3
"""Copy the publishable part of a Reflex checkout into a new directory, then scan it.

usage: export-oss.py --out DIR --deny-list FILE [--checkout DIR]

The file set is every tracked or untracked, non-ignored file of the checkout that
oss-export.txt does not exclude (a trailing "/" excludes a directory; other lines
are fnmatch globs). Symlinks are copied as symlinks and must stay inside the export.

FILE is a JSON object kept outside any repository:
  {"deny": ["regex", ...], "deny_cs": ["regex", ...]}
"deny" patterns match case-insensitively, "deny_cs" case-sensitively. Each is
tried against every path and file body (.gz files decompressed) before anything
is copied. Any match
means nothing is exported and the exit status is 1.
Matches are reported by file and pattern index only, so the report itself never
repeats a site value.

Exit status: 0 exported and clean, 1 a deny pattern matched, 2 usage or input error.
"""

from __future__ import annotations

import argparse
import fnmatch
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


def excludes(checkout: Path) -> list[str]:
    lines = (checkout / "oss-export.txt").read_text(encoding="utf-8").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.lstrip().startswith("#")]


def is_excluded(rel: str, rules: list[str]) -> bool:
    for rule in rules:
        if rule.endswith("/") and rel.startswith(rule):
            return True
        if rel == rule or fnmatch.fnmatch(rel, rule):
            return True
    return False


def file_set(checkout: Path) -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(checkout), "ls-files", "-co", "--exclude-standard", "-z"],
        capture_output=True, check=True,
    ).stdout.decode("utf-8")
    rules = excludes(checkout)
    return sorted(
        rel for rel in out.split("\0")
        if rel and not is_excluded(rel, rules)
        and ((checkout / rel).is_file() or (checkout / rel).is_symlink())
    )


def load_patterns(path: Path) -> list[re.Pattern[str]]:
    cfg = json.loads(path.read_text(encoding="utf-8"))
    pats = [re.compile(p, re.I) for p in cfg.get("deny", [])]
    pats += [re.compile(p) for p in cfg.get("deny_cs", [])]
    if not pats:
        raise ValueError("the deny list has no patterns")
    return pats


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--deny-list", required=True, type=Path)
    ap.add_argument("--checkout", type=Path, default=Path(__file__).resolve().parents[1])
    args = ap.parse_args(argv)

    checkout = args.checkout.resolve()
    out = args.out.resolve()
    if out.exists():
        print(f"export-oss: {out} already exists; choose a new directory", file=sys.stderr)
        return 2
    if out == checkout or checkout in out.parents:
        print("export-oss: --out must be outside the checkout", file=sys.stderr)
        return 2
    try:
        patterns = load_patterns(args.deny_list)
    except (OSError, ValueError, re.error) as exc:
        print(f"export-oss: cannot use the deny list: {type(exc).__name__}", file=sys.stderr)
        return 2

    files = file_set(checkout)
    hits: list[tuple[str, int]] = []
    for rel in files:
        src = checkout / rel
        if src.is_symlink():
            body = os.readlink(src)
        else:
            data = src.read_bytes()
            if rel.endswith(".gz"):
                try:
                    data = gzip.decompress(data)
                except (OSError, EOFError):
                    print(f"export-oss: cannot decompress {rel}; refusing", file=sys.stderr)
                    return 2
            body = data.decode("utf-8", "replace")
        for i, rx in enumerate(patterns):
            if rx.search(rel) or rx.search(body):
                hits.append((rel, i))
    if hits:
        for rel, i in hits:
            print(f"export-oss: deny pattern #{i} matches {rel}", file=sys.stderr)
        print(f"export-oss: refused, {len({r for r, _ in hits})} file(s) match; nothing exported",
              file=sys.stderr)
        return 1

    out.mkdir(parents=True)
    try:
        for rel in files:
            src, dst = checkout / rel, out / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_symlink():
                target = os.readlink(src)
                resolved = (dst.parent / target).resolve()
                if out not in resolved.parents:
                    raise ValueError(f"symlink {rel} points outside the export")
                os.symlink(target, dst)
            else:
                shutil.copy2(src, dst)
        for rel in files:
            if (out / rel).is_symlink() and not (out / rel).exists():
                raise ValueError(f"symlink {rel} is dangling in the export")
    except (OSError, ValueError) as exc:
        shutil.rmtree(out, ignore_errors=True)
        print(f"export-oss: {exc}; nothing exported", file=sys.stderr)
        return 2
    print(f"export-oss: {len(files)} files exported to {out}; deny list clean ({len(patterns)} patterns)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
