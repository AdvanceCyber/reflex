"""Playbook manifests (spec 3.6) [REQ-PB-001, REQ-SEC-016].

:func:`load` validates a manifest (a mapping, a JSON string, or a path to a
JSON file) and returns a :class:`Manifest`. It rejects, with
:class:`ManifestError`:

- any top-level key set other than the P1 v1 one, and a ``params_schema``
  whose keys differ from ``block_duration_s``, ``target_agent_ids`` and
  ``trigger_rule_ids``;
- webhook paths that do not fully match ``^/webhook/reflex-[a-z0-9-]+$``
  (``//evil.example/x``, ``https://x``, ``/webhook/reflex-p1-act/../x``): the
  engine base URL comes only from configuration, the manifest names a path;
- numbers out of range or of the wrong type (a JSON ``true`` is not an
  integer): ``trigger.min_level`` 0–16, ``approval_timeout_s`` 60–86400,
  ``cooldown_s`` 0–86400, and ``block_duration_s`` bounds inside 60–86400
  with the default between them.

Published versions are immutable in the database (``playbook_versions``
trigger, 3.3); every run references the version it used.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from reflex.constants import BLOCK_DURATION_MAX_S, BLOCK_DURATION_MIN_S

WEBHOOK_RE: Final = re.compile(r"/webhook/reflex-[a-z0-9-]+")
KEY_RE: Final = re.compile(r"P[0-9]{1,3}")
AGENT_ID_PATTERN: Final = "^[0-9]{3,5}$"
RULE_ID_PATTERN: Final = "^[0-9]{1,6}$"
TOP_KEYS: Final = frozenset({
    "key", "version", "name", "trigger", "approval_tier", "approval_timeout_s", "cooldown_s",
    "engine", "act_webhook", "rollback_webhook", "params_schema",
})
PARAM_KEYS: Final = frozenset({"block_duration_s", "target_agent_ids", "trigger_rule_ids"})
APPROVAL_TIERS: Final = ("one_tap",)
ENGINES: Final = ("n8n",)
MAX_FILE_BYTES: Final = 64 * 1024


class ManifestError(ValueError):
    """The manifest does not have the 3.6 shape."""


@dataclass(frozen=True)
class Manifest:
    """A validated playbook manifest; ``raw`` is the manifest as given (read-only)."""

    key: str
    version: int
    name: str
    min_level: int
    approval_tier: str
    approval_timeout_s: int
    cooldown_s: int
    engine: str
    act_webhook: str
    rollback_webhook: str
    block_duration_min_s: int
    block_duration_max_s: int
    block_duration_default_s: int
    raw: Mapping[str, Any] = field(repr=False)


def _int(value: Any, where: str, lo: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ManifestError(f"{where} must be an integer")
    if not lo <= value <= high:
        raise ManifestError(f"{where} must be between {lo} and {high}")
    return value


def _str(value: Any, where: str, max_len: int = 200) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= max_len or not value.isprintable():
        raise ManifestError(f"{where} must be 1-{max_len} printable characters")
    return value


def _webhook(value: Any, where: str) -> str:
    if not isinstance(value, str) or not WEBHOOK_RE.fullmatch(value):
        raise ManifestError(f"{where} must match ^/webhook/reflex-[a-z0-9-]+$")
    return value


def _exact_keys(obj: Any, keys: frozenset[str] | set[str], where: str) -> Mapping[str, Any]:
    if not isinstance(obj, Mapping):
        raise ManifestError(f"{where} must be an object")
    if set(obj) != set(keys):
        raise ManifestError(f"{where} keys must be exactly {sorted(keys)}")
    return obj


def _id_list_schema(value: Any, where: str, pattern: str, *, min_items: int | None) -> None:
    expected = {"type", "items"} | ({"minItems"} if min_items is not None else set())
    obj = _exact_keys(value, expected, where)
    if obj["type"] != "array":
        raise ManifestError(f"{where}.type must be array")
    if min_items is not None and _int(obj["minItems"], f"{where}.minItems", 1, 1) != min_items:
        raise ManifestError(f"{where}.minItems must be {min_items}")
    items = _exact_keys(obj["items"], {"type", "pattern"}, f"{where}.items")
    if items["type"] != "string" or items["pattern"] != pattern:
        raise ManifestError(f"{where}.items must be strings matching {pattern}")


def _params(value: Any) -> tuple[int, int, int]:
    schema = _exact_keys(value, PARAM_KEYS, "params_schema")
    duration = _exact_keys(schema["block_duration_s"], {"type", "minimum", "maximum", "default"},
                           "params_schema.block_duration_s")
    if duration["type"] != "integer":
        raise ManifestError("params_schema.block_duration_s.type must be integer")
    lo = _int(duration["minimum"], "block_duration_s.minimum", BLOCK_DURATION_MIN_S,
              BLOCK_DURATION_MAX_S)
    high = _int(duration["maximum"], "block_duration_s.maximum", lo, BLOCK_DURATION_MAX_S)
    default = _int(duration["default"], "block_duration_s.default", lo, high)
    _id_list_schema(schema["target_agent_ids"], "params_schema.target_agent_ids",
                    AGENT_ID_PATTERN, min_items=None)
    _id_list_schema(schema["trigger_rule_ids"], "params_schema.trigger_rule_ids",
                    RULE_ID_PATTERN, min_items=1)
    return lo, high, default


def _read(value: Mapping[str, Any] | str | Path) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    if isinstance(value, Path):
        try:
            if value.stat().st_size > MAX_FILE_BYTES:
                raise ManifestError(f"{value.name}: larger than {MAX_FILE_BYTES} bytes")
            text = value.read_text(encoding="utf-8")
        except OSError as exc:
            raise ManifestError(f"{value}: unreadable ({type(exc).__name__})") from None
    elif isinstance(value, str):
        text = value
    else:
        raise ManifestError("manifest must be an object, JSON text or a file path")
    try:
        parsed = json.loads(text)
    except ValueError:
        raise ManifestError("manifest is not valid JSON") from None
    if not isinstance(parsed, dict):
        raise ManifestError("manifest must be a JSON object")
    return parsed


def load(value: Mapping[str, Any] | str | Path) -> Manifest:
    """Validate a manifest; raise :class:`ManifestError` on any deviation from 3.6."""
    obj = _exact_keys(_read(value), TOP_KEYS, "manifest")
    key = obj["key"]
    if not isinstance(key, str) or not KEY_RE.fullmatch(key):
        raise ManifestError("key must look like P1")
    trigger = _exact_keys(obj["trigger"], {"min_level", "requires"}, "trigger")
    if trigger["requires"] != "srcip":
        raise ManifestError("trigger.requires must be srcip")
    if obj["approval_tier"] not in APPROVAL_TIERS:
        raise ManifestError(f"approval_tier must be one of {list(APPROVAL_TIERS)}")
    if obj["engine"] not in ENGINES:
        raise ManifestError(f"engine must be one of {list(ENGINES)}")
    lo, high, default = _params(obj["params_schema"])
    return Manifest(
        key=key,
        version=_int(obj["version"], "version", 1, 2**31 - 1),
        name=_str(obj["name"], "name"),
        min_level=_int(trigger["min_level"], "trigger.min_level", 0, 16),
        approval_tier=obj["approval_tier"],
        approval_timeout_s=_int(obj["approval_timeout_s"], "approval_timeout_s", 60, 86400),
        cooldown_s=_int(obj["cooldown_s"], "cooldown_s", 0, 86400),
        engine=obj["engine"],
        act_webhook=_webhook(obj["act_webhook"], "act_webhook"),
        rollback_webhook=_webhook(obj["rollback_webhook"], "rollback_webhook"),
        block_duration_min_s=lo,
        block_duration_max_s=high,
        block_duration_default_s=default,
        raw=MappingProxyType(dict(obj)),
    )
