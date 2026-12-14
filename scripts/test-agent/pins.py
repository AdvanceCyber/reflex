#!/usr/bin/env python3
"""pins.py: the three repository pins of the test agent's Wazuh ID (spec 7.5, 7.7, 10.3, REQ-CISO-035).

Used by ``setup.sh`` and ``teardown.sh`` (standard library only):

    pins.py show                 print the pinned value of each file as JSON
    pins.py check-unpinned <id>  exit 1 naming every file that still pins <id> (teardown gate)
    pins.py check-clear          exit 1 unless every file is unpinned (setup gate)
    pins.py pin <id>             write <id> into all three files (after setup enrols the agent)
    pins.py check-id <id>        exit 0 for a usable test-agent ID, 3 for a protected one
    pins.py unpin                write the unpinned value into all three files

The pins are the RBAC policy resource ``agent:id:<id>`` (``wazuh/rbac/policy.json``), the n8n Config
node value ``test_agent_id`` (``n8n/workflows/config.json``) and ``REFLEX_TEST_AGENT_ID``
in the site copy of ``reflex.env`` (``REFLEX_PINS_ENV``, default ``reflex.env`` beside
``REFLEX_SITE_ENV``, i.e. ``/etc/reflex/reflex.env``). The unpinned values are ``UNPINNED``,
``UNPINNED`` and the empty string. An ID is ``^[0-9]{3,5}$`` and never ``000`` or one of
``REFLEX_PROTECTED_AGENT_IDS`` in that reflex.env (13.4 target guard); any other ID exits 3 before a
file is written. Exit 64 on bad usage.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(os.environ.get("REFLEX_REPO_ROOT") or Path(__file__).resolve().parents[2])
POLICY = Path("wazuh/rbac/policy.json")
CONFIG = Path("n8n/workflows/config.json")
ENV = Path(os.environ.get("REFLEX_PINS_ENV")
           or Path(os.environ.get("REFLEX_SITE_ENV") or "/etc/reflex/site.env").parent / "reflex.env")
ID_RE = re.compile(r"^[0-9]{3,5}$")
UNPINNED = "UNPINNED"
ENV_RE = re.compile(r"^REFLEX_TEST_AGENT_ID=(.*)$", re.M)
PROTECTED_RE = re.compile(r"^REFLEX_PROTECTED_AGENT_IDS=(.*)$", re.M)


class PinError(Exception):
    """A pin file is not in the expected shape (exit 1)."""


def protected_ids(root: Path = ROOT) -> frozenset[str]:
    """000 plus REFLEX_PROTECTED_AGENT_IDS of the site reflex.env; unreadable or unset: PinError."""
    try:
        found = PROTECTED_RE.findall((root / ENV).read_text(encoding="utf-8"))
    except OSError as exc:
        raise PinError(f"{ENV}: unreadable ({exc.__class__.__name__})") from None
    ids = {i.strip() for i in found[-1].split(",") if i.strip()} if found else set()
    if not ids or not all(ID_RE.match(i) for i in ids):
        raise PinError(f"{ENV}: REFLEX_PROTECTED_AGENT_IDS must list the production agent IDs")
    return frozenset(ids | {"000"})


def valid_id(agent_id: str, root: Path = ROOT) -> bool:
    return bool(ID_RE.match(agent_id)) and agent_id not in protected_ids(root)


def _policy_value(root: Path) -> str:
    data = json.loads((root / POLICY).read_text(encoding="utf-8"))
    resources = data["policy"]["resources"]
    if not (isinstance(resources, list) and len(resources) == 1
            and isinstance(resources[0], str) and resources[0].startswith("agent:id:")):
        raise PinError(f"{POLICY}: policy.resources must be exactly one agent:id:<id>")
    return resources[0][len("agent:id:"):]


def _config_value(root: Path) -> str:
    value = json.loads((root / CONFIG).read_text(encoding="utf-8"))["test_agent_id"]
    if not isinstance(value, str):
        raise PinError(f"{CONFIG}: test_agent_id must be a string")
    return value


def _env_value(root: Path) -> str:
    found = ENV_RE.findall((root / ENV).read_text(encoding="utf-8"))
    if len(found) != 1:
        raise PinError(f"{ENV}: exactly one REFLEX_TEST_AGENT_ID= line expected")
    return found[0].strip()


def show(root: Path) -> dict[str, str]:
    try:
        return {str(POLICY): _policy_value(root), str(CONFIG): _config_value(root),
                str(ENV): _env_value(root)}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise PinError(f"pin file unreadable or malformed: {exc.__class__.__name__}") from None


POLICY_RE = re.compile(r'"agent:id:[^"]*"')
CONFIG_RE = re.compile(r'("test_agent_id"\s*:\s*)"[^"]*"')


def write(root: Path, policy_value: str, config_value: str, env_value: str) -> None:
    """Rewrite only the three pinned values, keeping every other byte of each file."""
    show(root)                                        # all three files well-formed, or PinError
    policy_text = (root / POLICY).read_text(encoding="utf-8")
    config_text = (root / CONFIG).read_text(encoding="utf-8")
    env_text = (root / ENV).read_text(encoding="utf-8")
    if len(POLICY_RE.findall(policy_text)) != 1 or len(CONFIG_RE.findall(config_text)) != 1:
        raise PinError("pin value occurs more than once; refusing to rewrite")
    (root / POLICY).write_text(POLICY_RE.sub(f'"agent:id:{policy_value}"', policy_text),
                               encoding="utf-8")
    (root / CONFIG).write_text(CONFIG_RE.sub(lambda m: f'{m.group(1)}"{config_value}"', config_text),
                               encoding="utf-8")
    (root / ENV).write_text(ENV_RE.sub(f"REFLEX_TEST_AGENT_ID={env_value}", env_text),
                            encoding="utf-8")
    if show(root) != {str(POLICY): policy_value, str(CONFIG): config_value, str(ENV): env_value}:
        raise PinError("pin rewrite did not read back as written")


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("show", "check-unpinned", "check-clear", "pin", "unpin", "check-id"):
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 64
    cmd, rest = argv[0], argv[1:]
    needs_id = cmd in ("check-unpinned", "pin", "check-id")
    if len(rest) != (1 if needs_id else 0):
        print(f"pins: usage: pins.py {cmd}{' <id>' if needs_id else ''}", file=sys.stderr)
        return 64
    try:
        if needs_id and not valid_id(rest[0]):
            print(f"pins: refusing agent ID {rest[0]!r}: not ^[0-9]{{3,5}}$ or a protected production"
                  " agent (000 and REFLEX_PROTECTED_AGENT_IDS)", file=sys.stderr)
            return 3
        if cmd == "check-id":
            return 0
        values = show(ROOT)
        if cmd == "show":
            print(json.dumps(values, indent=2))
            return 0
        if cmd == "check-unpinned":
            still = [path for path, value in values.items() if value == rest[0]]
            for path in still:
                print(f"pins: {path} still pins agent {rest[0]}", file=sys.stderr)
            return 1 if still else 0
        if cmd == "check-clear":
            unpinned = {str(POLICY): UNPINNED, str(CONFIG): UNPINNED, str(ENV): ""}
            pinned = [p for p, v in values.items() if v != unpinned[p]]
            for path in pinned:
                print(f"pins: {path} pins agent {values[path]!r}; tear that agent down first",
                      file=sys.stderr)
            return 1 if pinned else 0
        if cmd == "pin":
            write(ROOT, rest[0], rest[0], rest[0])
        else:
            write(ROOT, UNPINNED, UNPINNED, "")
        print(json.dumps(show(ROOT), indent=2))
        return 0
    except PinError as exc:
        print(f"pins: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
