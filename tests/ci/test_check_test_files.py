"""``scripts/ci/check-test-files.py`` (spec 13.2): a module without a test file fails the gate."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [pytest.mark.wp19]

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci" / "check-test-files.py"


def run(root: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", str(SCRIPT), "--root", str(root)], capture_output=True,
                          text=True, timeout=60)


def test_repository_passes():
    done = run(ROOT)
    assert done.returncode == 0, done.stderr


def _tree(tmp_path: Path) -> Path:
    for pkg in ("services", "domain", "crypto", "telegram", "web"):
        (tmp_path / "src" / "reflex" / pkg).mkdir(parents=True)
        (tmp_path / "src" / "reflex" / pkg / "__init__.py").write_text("")
    (tmp_path / "tests" / "unit").mkdir(parents=True)
    return tmp_path


def test_missing_test_file_fails_and_names_the_module(tmp_path):
    root = _tree(tmp_path)
    (root / "src/reflex/services/orphan.py").write_text("")
    (root / "src/reflex/web/routes_x.py").write_text("")
    (root / "src/reflex/web/common.py").write_text("")          # not a routes_ module: not covered
    done = run(root)
    assert done.returncode == 1
    assert "reflex.services.orphan" in done.stderr and "reflex.web.routes_x" in done.stderr
    assert "reflex.web.common" not in done.stderr


@pytest.mark.parametrize("text,name", [
    ("", "test_orphan.py"),
    ("from reflex.services.orphan import thing\n", "test_any.py"),
    ("import reflex.services.orphan\n", "test_any.py"),
    ("from reflex.services import clock, orphan\n", "test_any.py"),
])
def test_named_or_importing_test_file_satisfies(tmp_path, text, name):
    root = _tree(tmp_path)
    (root / "src/reflex/services/orphan.py").write_text("")
    (root / "tests/unit" / name).write_text(text)
    assert run(root).returncode == 0


def test_mention_in_a_comment_does_not_count(tmp_path):
    root = _tree(tmp_path)
    (root / "src/reflex/services/orphan.py").write_text("")
    (root / "tests/unit/test_any.py").write_text("# reflex.services.orphan is covered elsewhere\n")
    assert run(root).returncode == 1
