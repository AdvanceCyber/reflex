"""Anchor lines: format, parse, and the `verify --anchors` input (spec 3.7, 6.8, 12.7).

[REQ-CISO-022]

The 03:05 anchor job writes ``reflex-anchor seq=<n> hash=<64 hex>
at=<YYYY-MM-DDTHH:MM:SS.ffffffZ>`` to ``anchor.log``; the Reflex host's Wazuh agent
ships it to the manager, and ``export-alerts.py --anchors`` extracts the lines again. ``reflex
ledger verify --anchors FILE`` compares each line's hash with ``ledger.hash``
at that seq (:func:`reflex.ledger.verify.verify_chain`); seq 0 is the genesis
head (32 zero bytes).
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from reflex.ledger.canonical import HASH_LEN, MAX_SAFE_INTEGER, TIMESTAMP_FORMAT, format_timestamp

ANCHOR_LINE_RE: Final = re.compile(
    r"reflex-anchor seq=(0|[1-9][0-9]{0,15}) hash=([0-9a-f]{64})"
    r" at=([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z)"
)
MAX_ANCHOR_FILE_BYTES: Final = 64 * 1024 * 1024


class AnchorFileError(ValueError):
    """The anchors file cannot be read or holds a line that is not an anchor line."""


@dataclass(frozen=True)
class Anchor:
    """One anchor: the ledger head ``(seq, hash)`` recorded at ``at``."""

    seq: int
    hash: bytes
    at: str


def format_anchor_line(seq: int, digest: bytes, at: dt.datetime) -> str:
    """``reflex-anchor seq=<n> hash=<hex> at=<ts>`` without the trailing newline."""
    if isinstance(seq, bool) or not isinstance(seq, int) or not 0 <= seq <= MAX_SAFE_INTEGER:
        raise ValueError("anchor seq must be a non-negative integer")
    if len(digest) != HASH_LEN:
        raise ValueError("anchor hash must be 32 bytes")
    return f"reflex-anchor seq={seq} hash={bytes(digest).hex()} at={format_timestamp(at)}"


def parse_anchor_line(line: str) -> Anchor:
    """Parse one anchor line (surrounding whitespace ignored); raise on anything else."""
    match = ANCHOR_LINE_RE.fullmatch(line.strip())
    if match is None:
        raise AnchorFileError("not an anchor line")
    seq_text, hex_hash, at = match.groups()
    try:
        dt.datetime.strptime(at, TIMESTAMP_FORMAT)
    except ValueError:
        raise AnchorFileError("anchor timestamp is not a valid date and time") from None
    seq = int(seq_text)
    if seq > MAX_SAFE_INTEGER:
        raise AnchorFileError("anchor seq out of range")
    return Anchor(seq, bytes.fromhex(hex_hash), at)


def parse_anchor_lines(lines: Iterable[str]) -> dict[int, Anchor]:
    """Parse anchor lines into ``{seq: Anchor}``; blank lines are skipped.

    Two lines for the same seq with different hashes are themselves a
    contradiction and raise.
    """
    anchors: dict[int, Anchor] = {}
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            anchor = parse_anchor_line(line)
        except AnchorFileError as exc:
            raise AnchorFileError(f"line {number}: {exc}") from None
        known = anchors.get(anchor.seq)
        if known is not None and known.hash != anchor.hash:
            raise AnchorFileError(f"line {number}: seq {anchor.seq} anchored with two hashes")
        anchors.setdefault(anchor.seq, anchor)
    return anchors


def load_anchors(path: Path | str) -> dict[int, Anchor]:
    """Read an anchors file (UTF-8 text, one anchor line per line)."""
    path = Path(path)
    try:
        if path.stat().st_size > MAX_ANCHOR_FILE_BYTES:
            raise AnchorFileError(f"{path}: larger than {MAX_ANCHOR_FILE_BYTES} bytes")
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AnchorFileError(f"{path}: {exc}") from None
    return parse_anchor_lines(text.splitlines())


def anchors_by_seq(anchors: Mapping[int, Anchor] | Iterable[Anchor] | None) -> dict[int, bytes]:
    """``{seq: hash}`` from a mapping or an iterable of anchors."""
    if anchors is None:
        return {}
    items = anchors.values() if isinstance(anchors, Mapping) else anchors
    out: dict[int, bytes] = {}
    for anchor in items:
        known = out.get(anchor.seq)
        if known is not None and known != anchor.hash:
            raise AnchorFileError(f"seq {anchor.seq} anchored with two hashes")
        out[anchor.seq] = anchor.hash
    return out
