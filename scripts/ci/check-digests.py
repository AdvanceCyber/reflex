#!/usr/bin/env python3
"""Fail on any container image or CI action that is not pinned (spec 2.4, 10.6).

Checks, over the repository (excluding docs/, .git/ and virtualenvs):

* every Dockerfile ``FROM`` names an image by ``@sha256:<64 hex>`` (or a
  ``@sha256:${VAR}`` substitution), unless it refers to an earlier build stage;
* every ``image:`` line in a YAML file is pinned the same way, except Reflex's
  own locally built images, which deploy checks by image ID instead;
* a literal digest given for a reference listed in ``deploy/reflex-host/image-lock.json``
  equals the digest recorded there (one source of truth);
* ``deploy/reflex-host/image-lock.json`` holds a digest for every third-party image of
  spec 2.4: ``python:3.12-slim-trixie``, ``postgres:16``, the test-agent base
  ``wazuh/wazuh-agent:4.14.11`` and ``n8nio/n8n:2.20.9`` (AT-023 part 1);
* every gate-tool image in ``requirements/tools.txt`` (``#image`` lines for
  semgrep, gitleaks, trivy and syft, spec 2.3 and 10.6) is pinned by a literal
  ``@sha256:`` digest;
* every ``uses:`` in ``.github/workflows/*.yml`` is pinned to a 40-hex commit SHA
  (REQ-CISO-029).

Run as ``python3 -I scripts/ci/check-digests.py`` from the repository root.
Standard library only. Exit 0 when clean, 1 on any violation, 2 on a usage error.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCK_FILE = ROOT / "deploy" / "reflex-host" / "image-lock.json"
TOOLS_FILE = ROOT / "requirements" / "tools.txt"

# Third-party images every deployment and test path uses (spec 2.4).
REQUIRED_LOCK_REFS = ("python:3.12-slim-trixie", "postgres:16", "wazuh/wazuh-agent:4.14.11",
                      "n8nio/n8n:2.20.9")
# Gate tools run from their official images (spec 2.3, 10.6).
REQUIRED_TOOL_IMAGES = ("semgrep", "gitleaks", "trivy", "syft")
TOOL_IMAGE_RE = re.compile(
    r"^#image\s+(?P<tool>[a-z0-9-]+)\s+(?P<version>\S+)\s+(?P<image>\S+)\s*$")

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "docs", "__pycache__", ".ruff_cache",
             ".pytest_cache", ".mypy_cache", "build", "dist"}

DIGEST_RE = re.compile(r"@sha256:(?:[0-9a-f]{64}|\$\{[A-Z0-9_]+(?::[?-][^}]*)?\})")
LITERAL_DIGEST_RE = re.compile(r"^(?P<ref>[^@\s]+)@(?P<digest>sha256:[0-9a-f]{64})$")
FROM_RE = re.compile(r"^\s*FROM\s+(?P<rest>.+?)\s*$", re.IGNORECASE)
IMAGE_RE = re.compile(r"^\s*-?\s*image:\s*(?P<value>.+?)\s*(?:#.*)?$")
USES_RE = re.compile(r"^\s*-?\s*uses:\s*(?P<value>\S+)")
SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")

# Own images, built locally and checked by image ID at deploy (spec 2.4), including
# the derived PostgreSQL image of erratum E-02, whose Dockerfile FROM is checked above, and
# the scratch images scripts/scratch/run.sh builds from the pinned commit (spec 13.3), whose
# Dockerfile FROM lines are checked above too.
OWN_IMAGE_RE = re.compile(
    r"^(?:\$\{(?:REFLEX_IMAGE|REFLEX_PG_IMAGE|REFLEX_TEST_AGENT_IMAGE"
    r"|SCRATCH_IMAGE|SCRATCH_PG_IMAGE|SCRATCH_AGENT_IMAGE)(?:[:?}-]|$)"
    r"|(?:reflex|reflex-postgres|reflex-test-agent|reflex-scratch)(?::|$))"
)


def iter_files() -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            found.append(Path(dirpath) / name)
    return found


def is_dockerfile(path: Path) -> bool:
    name = path.name
    return name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile")


def is_yaml(path: Path) -> bool:
    return path.suffix in {".yml", ".yaml"}


def rel(path: Path) -> str:
    return str(path.relative_to(ROOT))


def load_lock(errors: list[str]) -> dict[str, str]:
    """Return {ref: digest} from image-lock.json, validating its shape."""
    if not LOCK_FILE.is_file():
        errors.append(f"{rel(LOCK_FILE)}: missing")
        return {}
    try:
        data = json.loads(LOCK_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        errors.append(f"{rel(LOCK_FILE)}: unreadable ({exc.__class__.__name__})")
        return {}
    digests = data.get("digests") if isinstance(data, dict) else None
    if not isinstance(digests, dict) or not digests:
        errors.append(f"{rel(LOCK_FILE)}: 'digests' must be a non-empty object")
        return {}
    refs: dict[str, str] = {}
    for key, entry in digests.items():
        ref = entry.get("ref") if isinstance(entry, dict) else None
        digest = entry.get("digest") if isinstance(entry, dict) else None
        if not isinstance(ref, str) or not isinstance(digest, str) \
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            errors.append(f"{rel(LOCK_FILE)}: digests.{key} needs 'ref' and 'sha256:<64 hex>'")
            continue
        refs[ref] = digest
    for ref in REQUIRED_LOCK_REFS:
        if ref not in refs:
            errors.append(f"{rel(LOCK_FILE)}: no digest recorded for {ref} (spec 2.4)")
    return refs


def check_tool_images(errors: list[str]) -> int:
    """Check the ``#image`` gate-tool pins in requirements/tools.txt."""
    if not TOOLS_FILE.is_file():
        errors.append(f"{rel(TOOLS_FILE)}: missing")
        return 0
    seen: dict[str, str] = {}
    for lineno, line in enumerate(TOOLS_FILE.read_text(encoding="utf-8").splitlines(), 1):
        if not line.startswith("#image"):
            continue
        where = f"{rel(TOOLS_FILE)}:{lineno}"
        match = TOOL_IMAGE_RE.match(line)
        if not match:
            errors.append(f"{where}: malformed; expected "
                          "'#image <tool> <version> <ref>@sha256:<digest>'")
            continue
        tool, image = match.group("tool"), match.group("image")
        if tool in seen:
            errors.append(f"{where}: {tool} pinned twice")
            continue
        if not LITERAL_DIGEST_RE.match(image):
            errors.append(f"{where}: {tool} image {image} is not pinned by a literal "
                          "@sha256: digest")
            continue
        seen[tool] = image
    for tool in REQUIRED_TOOL_IMAGES:
        if tool not in seen:
            errors.append(f"{rel(TOOLS_FILE)}: no '#image {tool} ...' pin (spec 2.3, 10.6)")
    return len(seen)


def check_lock_match(where: str, image: str, lock: dict[str, str], errors: list[str]) -> None:
    match = LITERAL_DIGEST_RE.match(image)
    if not match:
        return
    ref = match.group("ref")
    if ref in lock and lock[ref] != match.group("digest"):
        errors.append(f"{where}: digest for {ref} differs from {rel(LOCK_FILE)}")


def check_dockerfile(path: Path, lock: dict[str, str], errors: list[str]) -> int:
    stages: set[str] = set()
    count = 0
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = FROM_RE.match(line)
        if not match:
            continue
        count += 1
        tokens = [t for t in match.group("rest").split() if not t.startswith("--")]
        if not tokens:
            errors.append(f"{rel(path)}:{lineno}: malformed FROM")
            continue
        image = tokens[0]
        if len(tokens) >= 3 and tokens[1].lower() == "as":
            stages.add(tokens[2].lower())
        if image.lower() in stages or image == "scratch":
            continue
        where = f"{rel(path)}:{lineno}"
        if not DIGEST_RE.search(image):
            errors.append(f"{where}: FROM {image} is not pinned by @sha256:")
            continue
        check_lock_match(where, image, lock, errors)
    return count


def check_yaml(path: Path, lock: dict[str, str], errors: list[str]) -> tuple[int, int]:
    images = 0
    uses = 0
    workflow = rel(path).startswith(".github/workflows/")
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        where = f"{rel(path)}:{lineno}"
        match = IMAGE_RE.match(line)
        if match:
            images += 1
            value = match.group("value").strip().strip("'\"")
            if OWN_IMAGE_RE.match(value):
                continue
            if not DIGEST_RE.search(value):
                errors.append(f"{where}: image {value} is not pinned by @sha256:")
                continue
            check_lock_match(where, value, lock, errors)
            continue
        if workflow:
            match = USES_RE.match(line)
            if match:
                uses += 1
                value = match.group("value").strip("'\"")
                if value.startswith("./"):
                    continue
                if value.startswith("docker://"):
                    if not DIGEST_RE.search(value):
                        errors.append(f"{where}: uses {value} is not pinned by @sha256:")
                    continue
                if not SHA_PIN_RE.match(value):
                    errors.append(f"{where}: uses {value} is not pinned to a commit SHA")
    return images, uses


def main(argv: list[str]) -> int:
    if len(argv) > 1:
        print("usage: python3 -I scripts/ci/check-digests.py", file=sys.stderr)
        return 2
    errors: list[str] = []
    lock = load_lock(errors)
    n_tools = check_tool_images(errors)
    n_from = n_image = n_uses = 0
    for path in iter_files():
        try:
            if is_dockerfile(path):
                n_from += check_dockerfile(path, lock, errors)
            elif is_yaml(path):
                images, uses = check_yaml(path, lock, errors)
                n_image += images
                n_uses += uses
        except UnicodeDecodeError:
            errors.append(f"{rel(path)}: not UTF-8 text")
    for err in errors:
        print(f"check-digests: {err}")
    summary = (f"check-digests: {n_from} FROM, {n_image} image:, {n_uses} uses:, "
               f"{n_tools} tool images checked; {len(lock)} locked digests; "
               f"{len(errors)} violation(s)")
    print(summary)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
