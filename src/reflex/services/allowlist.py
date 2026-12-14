"""Allowlist entries and the critical-infrastructure list (spec 3.2, 10.2, 12.8)
[REQ-PB-005, REQ-CISO-009].

- :func:`load_critical` validates ``critical-infra.json`` (10.2 format); any
  missing key, invalid or non-normalised CIDR, bad note or future
  ``fetched_on`` raises :class:`AllowlistInputError` (the CLI exits 65 with no
  change).
- :func:`seeds_path` finds the seed copy: ``REFLEX_SEEDS_DIR`` if set, else the
  source checkout's ``seeds/``, else ``/app/seeds`` in the image.
- :func:`summary` is the ``"<n> entries sha256 <hex>"`` text that
  ``allowlist sync-critical`` ledgers as the old and new values (10.2): the
  SHA-256 of the RFC 8785 form of the entries sorted by CIDR.

Reflex makes no outbound request for this list; the file is refreshed on the
builder's machine by ``scripts/ops/fetch-critical-infra.py`` and baked into
the image.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

import rfc8785

CATEGORIES: Final = ("own_server", "home_vpn", "critical_infra", "other")
CRITICAL: Final = "critical_infra"
CRITICAL_FILE: Final = "critical-infra.json"
CRITICAL_ENTRY_KEYS: Final = frozenset({"cidr", "note", "source", "fetched_on"})
NOTE_MAX: Final = 200
SOURCE_MAX: Final = 512
MAX_FILE_BYTES: Final = 4 * 1024 * 1024
_SOURCE_ROOT: Final = Path(__file__).resolve().parents[3]
_IMAGE_ROOT: Final = Path("/app")


class AllowlistInputError(ValueError):
    """An allowlist value or the critical-infrastructure file is invalid."""


@dataclass(frozen=True)
class CriticalEntry:
    cidr: str
    note: str
    source: str
    fetched_on: dt.date

    def as_json(self) -> dict[str, str]:
        return {"cidr": self.cidr, "note": self.note, "source": self.source,
                "fetched_on": self.fetched_on.isoformat()}


def seeds_path(name: str, env: Mapping[str, str] | None = None) -> Path:
    """Locate a seed file (environment, source checkout, image)."""
    env = os.environ if env is None else env
    configured = env.get("REFLEX_SEEDS_DIR", "").strip()
    if configured:
        return Path(configured) / name
    source = _SOURCE_ROOT / "seeds" / name
    if source.is_file():
        return source
    return _IMAGE_ROOT / "seeds" / name


def normalise_cidr(value: Any) -> str:
    """A single address or a CIDR with no host bits set, as PostgreSQL ``cidr`` text."""
    if not isinstance(value, str) or not value or len(value) > 64:
        raise AllowlistInputError("cidr must be an IP address or CIDR")
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError:
        raise AllowlistInputError(f"invalid CIDR {value!r} (host bits set or not an address)")\
            from None
    return str(net)


def check_note(value: Any) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= NOTE_MAX or not value.isprintable():
        raise AllowlistInputError(f"note must be 1-{NOTE_MAX} printable characters")
    return value


def check_source(value: Any) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= SOURCE_MAX \
            or not value.isprintable():
        raise AllowlistInputError(f"source must be 1-{SOURCE_MAX} printable characters")
    return value


def check_fetched_on(value: Any, today: dt.date) -> dt.date:
    try:
        day = dt.date.fromisoformat(value)
    except (TypeError, ValueError):
        raise AllowlistInputError("fetched_on must be an ISO date (YYYY-MM-DD)") from None
    if day > today:
        raise AllowlistInputError("fetched_on is in the future")
    return day


def load_critical(path: Path | str, *, today: dt.date) -> list[CriticalEntry]:
    """Validate ``critical-infra.json``; every entry or nothing (10.2)."""
    path = Path(path)
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise AllowlistInputError(f"{path.name}: larger than {MAX_FILE_BYTES} bytes")
        doc = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise AllowlistInputError(f"{path}: file not found") from None
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise AllowlistInputError(f"{path.name}: unreadable ({type(exc).__name__})") from None
    if not isinstance(doc, dict) or doc.get("version") != 1 \
            or not isinstance(doc.get("entries"), list):
        raise AllowlistInputError(f"{path.name} must be {{version: 1, entries: [...]}}")
    if not isinstance(doc.get("generated_at"), str):
        raise AllowlistInputError(f"{path.name}: generated_at is missing")
    entries: list[CriticalEntry] = []
    seen: set[str] = set()
    for i, raw in enumerate(doc["entries"]):
        where = f"{path.name} entry {i}"
        if not isinstance(raw, dict) or set(raw) != CRITICAL_ENTRY_KEYS:
            raise AllowlistInputError(f"{where}: keys must be exactly "
                                      f"{sorted(CRITICAL_ENTRY_KEYS)}")
        try:
            cidr = normalise_cidr(raw["cidr"])
            if cidr != raw["cidr"]:
                raise AllowlistInputError(f"CIDR {raw['cidr']!r} is not normalised ({cidr})")
            entry = CriticalEntry(cidr=cidr, note=check_note(raw["note"]),
                                  source=check_source(raw["source"]),
                                  fetched_on=check_fetched_on(raw["fetched_on"], today))
        except AllowlistInputError as exc:
            raise AllowlistInputError(f"{where}: {exc}") from None
        if cidr in seen:
            raise AllowlistInputError(f"{where}: duplicate CIDR {cidr}")
        seen.add(cidr)
        entries.append(entry)
    return entries


def summary(entries: Iterable[Mapping[str, str]]) -> str:
    """``"<n> entries sha256 <hex>"`` over the JCS form of the entries sorted by CIDR."""
    rows = sorted((dict(e) for e in entries), key=lambda e: (e["cidr"], e["source"]))
    digest = hashlib.sha256(rfc8785.dumps(rows)).hexdigest()
    return f"{len(rows)} entries sha256 {digest}"
