"""Independent RFC 8785 serialiser for the ledger subset (spec 3.7 test vectors).

Hand-written, sharing no code with ``rfc8785`` or ``reflex.ledger``: objects,
strings and integers in the safe range only. Used once to generate the
expected values in ``vectors.json`` (cross-checked with ``openssl dgst
-sha256``) and again by the tests as a second opinion.

Run ``python tests/ledger/independent_jcs.py`` to print regenerated vectors.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

MAX_SAFE = 2**53 - 1
_SHORT_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n",
                  "\r": "\\r", "\t": "\\t"}


class Unsupported(ValueError):
    """A value outside the int/string/object subset."""


def _string(s: str) -> str:
    out = ['"']
    for ch in s:
        if ch in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[ch])
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_key(s: str) -> list[int]:
    data = s.encode("utf-16-be")
    return [int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2)]


def serialise(value) -> str:
    if isinstance(value, bool) or value is None or isinstance(value, float):
        raise Unsupported(f"{type(value).__name__} not in the ledger subset")
    if isinstance(value, int):
        if abs(value) > MAX_SAFE:
            raise Unsupported("integer outside the safe range")
        return str(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: _utf16_key(kv[0]))
        return "{" + ",".join(_string(k) + ":" + serialise(v) for k, v in items) + "}"
    raise Unsupported(f"{type(value).__name__} not in the ledger subset")


def chain_hash(prev_hash_hex: str, canonical: str) -> str:
    return hashlib.sha256(bytes.fromhex(prev_hash_hex) + canonical.encode("utf-8")).hexdigest()


def regenerate(path: Path) -> dict:
    """Recompute ``expected`` for every valid vector of ``path``."""
    doc = json.loads(path.read_text(encoding="utf-8"))
    for vec in doc["vectors"]:
        if vec.get("reject"):
            continue
        canonical = serialise(vec["object"])
        vec["expected_canonical"] = canonical
        vec["expected_hash"] = chain_hash(vec["object"]["prev_hash"], canonical)
    return doc


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("vectors.json")
    print(json.dumps(regenerate(target), indent=2, ensure_ascii=False))
