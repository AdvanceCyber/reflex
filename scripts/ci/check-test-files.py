#!/usr/bin/env python3
"""check-test-files.py: every covered module has a test file (spec 13.2; a 10.6-style gate from WP-19 on).

Covered modules: ``src/reflex/services/*.py``, ``domain/*.py``, ``crypto/*.py``, ``telegram/*.py`` and
``web/routes_*.py`` (``__init__.py`` excluded). A module ``reflex.<pkg>.<name>`` has a test file when some
``tests/**/test_*.py`` is named ``test_<name>.py`` or imports the module by its dotted name
(``import reflex.<pkg>.<name>``, ``from reflex.<pkg>.<name> import ...`` or
``from reflex.<pkg> import <name>``). Standard library only. Exit 0 when every module has one, 1 listing
each module without, 64 on arguments.

    python3 -I scripts/ci/check-test-files.py [--root <repository root>]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

PACKAGES = (("services", "*.py"), ("domain", "*.py"), ("crypto", "*.py"), ("telegram", "*.py"),
            ("web", "routes_*.py"))


def covered_modules(root: Path) -> list[tuple[str, str]]:
    out = []
    for pkg, pattern in PACKAGES:
        for path in sorted((root / "src" / "reflex" / pkg).glob(pattern)):
            if path.name != "__init__.py":
                out.append((pkg, path.stem))
    return out


def has_test(pkg: str, name: str, tests: dict[str, str]) -> bool:
    dotted = re.escape(f"reflex.{pkg}.{name}")
    rx = re.compile(rf"^\s*(?:import\s+{dotted}\b|from\s+{dotted}\s+import\b|"
                    rf"from\s+reflex\.{re.escape(pkg)}\s+import\s+(?:\(\s*)?(?:[\w\s,]*,\s*)?{re.escape(name)}\b)",
                    re.M)
    return any(Path(path).name == f"test_{name}.py" or rx.search(text) for path, text in tests.items())


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 64 if exc.code else 0
    root = Path(args.root)
    tests = {str(p): p.read_text(encoding="utf-8", errors="replace") for p in (root / "tests").rglob("test_*.py")}
    modules = covered_modules(root)
    missing = [f"reflex.{pkg}.{name}" for pkg, name in modules if not has_test(pkg, name, tests)]
    for module in missing:
        print(f"check-test-files: no test file for {module}", file=sys.stderr)
    if missing:
        return 1
    print(f"check-test-files: {len(modules)} modules, each with a test file")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
