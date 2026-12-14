"""The files deploy.sh copies to the Reflex host for the host watchdog run without the image (erratum E-04).

The host has python3 (3.11+) and nothing else from Reflex: every module listed
in deploy/reflex-host/watchdog-files.txt may import only the standard library and the
other listed modules, and must parse as Python 3.11. Every new shell script is
shellcheck-clean, and no watchdog file calls the update-polling method.
"""

from __future__ import annotations

import ast
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
LISTED = [line.strip() for line in
          (ROOT / "deploy" / "reflex-host" / "watchdog-files.txt").read_text().splitlines()
          if line.strip() and not line.startswith("#")]
SHELL = ["deploy/reflex-host/deploy.sh", "deploy/reflex-host/install-deadman-access.sh",
         "deploy/reflex-host/reflex-watchdog-status", "deploy/deadman/install.sh", "deploy/deadman/render-notify.sh"]
HOST_SCRIPTS = ["deploy/reflex-host/reflex-watchdog", "deploy/deadman/reflex-deadman.py"]


def _module_name(rel: str) -> str:
    name = rel[:-3].replace("/", ".")
    return name[: -len(".__init__")] if name.endswith(".__init__") else name


def _imports(tree: ast.AST, package: str) -> set[str]:
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = package.rsplit(".", node.level - 1)[0] if node.level > 1 else package
                out.add(f"{base}.{node.module}" if node.module else base)
            elif node.module:
                out.add(node.module)
                out.update(f"{node.module}.{a.name}" for a in node.names)
    return out


def test_listed_files_exist():
    for rel in LISTED:
        assert (SRC / rel).is_file(), rel


def test_listed_modules_import_only_stdlib_and_each_other():
    listed = {_module_name(rel) for rel in LISTED}
    stdlib = sys.stdlib_module_names
    for rel in LISTED:
        name = _module_name(rel)
        package = name if rel.endswith("__init__.py") else name.rsplit(".", 1)[0]
        tree = ast.parse((SRC / rel).read_text(), filename=rel)
        for imported in _imports(tree, package):
            top = imported.split(".")[0]
            if top == "__future__" or top in stdlib:
                continue
            # "from reflex.watchdog import checks" names a listed module or a listed package.
            assert imported in listed or imported.rsplit(".", 1)[0] in listed, (rel, imported)


def test_package_inits_import_nothing():
    for rel in LISTED:
        if rel.endswith("__init__.py"):
            tree = ast.parse((SRC / rel).read_text())
            assert not [n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
                        and not (isinstance(n, ast.ImportFrom) and n.module == "__future__")], rel


@pytest.mark.parametrize("rel", [*(f"src/{r}" for r in LISTED), *HOST_SCRIPTS])
def test_parses_as_python_311(rel):
    ast.parse((ROOT / rel).read_text(), filename=rel, feature_version=(3, 11))


def test_no_update_polling_anywhere_in_the_watchdog():
    method = "get" + "Updates"
    files = [*(SRC / r for r in LISTED), *(ROOT / p for p in HOST_SCRIPTS),
             *(SRC / "reflex" / "watchdog").glob("*.py")]
    for path in files:
        assert method not in path.read_text(), path


def test_runner_puts_the_lib_dir_first():
    text = (ROOT / "deploy" / "reflex-host" / "reflex-watchdog").read_text()
    assert text.startswith("#!/usr/bin/python3 -I")
    assert "/opt/reflex/watchdog/lib" in text and "reflex.watchdog.host" in text


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
@pytest.mark.parametrize("rel", SHELL)
def test_shellcheck(rel):
    done = subprocess.run(["shellcheck", "-x", str(ROOT / rel)], capture_output=True, text=True,
                          check=False, cwd=ROOT / Path(rel).parent)
    assert done.returncode == 0, done.stdout + done.stderr
