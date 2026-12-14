"""Intake request MAC (spec 5.4.1, 5.4.2 step 3, 5.3.2) [REQ-SEC-003, REQ-CISO-034].

MAC input, all ASCII::

    "reflex-intake-v1\\n" + key_id + "\\n" + timestamp + "\\n" + "POST\\n"
    + "/api/v1/intake/wazuh" + "\\n" + hex(sha256(body))

MAC = HMAC-SHA256(key = ASCII bytes of the ring entry, msg = MAC input), sent
as ``X-Reflex-Signature: v1=<64 lowercase hex>``. The path is the literal route
path; a query string is never part of the MAC.

:func:`verify` computes exactly one HMAC per call whatever the outcome: an
unknown or malformed key ID is checked with a fixed dummy key, so timing does
not reveal ring membership (5.3.2). It returns ``None`` on success or one of
the failure reasons ``malformed``, ``unknown_kid``, ``skew``, ``bad_signature``;
every reason maps to the same 403 body.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Final

from reflex.constants import INTAKE_SKEW_WINDOW_S, KID_RE
from reflex.crypto.keyring import KeyRing

MAC_LABEL: Final = "reflex-intake-v1"
INTAKE_METHOD: Final = "POST"
INTAKE_PATH: Final = "/api/v1/intake/wazuh"
SIGNATURE_PREFIX: Final = "v1="
SIGNATURE_RE: Final = re.compile(r"v1=[0-9a-f]{64}")
TIMESTAMP_RE: Final = re.compile(r"[0-9]{10}")

# Used only to spend one HMAC on a request whose key ID is not in the ring.
_DUMMY_KEY: Final = b"reflex-intake-dummy-key-never-matches-any-ring-entry-0000000000"

REASON_MALFORMED: Final = "malformed"
REASON_UNKNOWN_KID: Final = "unknown_kid"
REASON_SKEW: Final = "skew"
REASON_BAD_SIGNATURE: Final = "bad_signature"


def _ascii(value: str) -> bytes:
    # Header values are latin-1 text; anything non-ASCII is malformed and must
    # still produce a byte string so the single HMAC is always computed.
    return value.encode("ascii", "replace")


def mac_input(key_id: str, timestamp: str, body: bytes) -> bytes:
    """The exact bytes the MAC covers (5.4.1)."""
    return b"\n".join(
        (
            MAC_LABEL.encode("ascii"),
            _ascii(key_id),
            _ascii(timestamp),
            INTAKE_METHOD.encode("ascii"),
            INTAKE_PATH.encode("ascii"),
            hashlib.sha256(body).hexdigest().encode("ascii"),
        )
    )


def compute(key: bytes, key_id: str, timestamp: str, body: bytes) -> str:
    """HMAC-SHA256 of the MAC input as lowercase hex."""
    return hmac.new(key, mac_input(key_id, timestamp, body), hashlib.sha256).hexdigest()


def sign(key: bytes, key_id: str, timestamp: str, body: bytes) -> str:
    """The ``X-Reflex-Signature`` header value, ``v1=<hex>``."""
    return SIGNATURE_PREFIX + compute(key, key_id, timestamp, body)


def verify(
    ring: KeyRing, key_id: str, timestamp: str, signature: str, body: bytes, now: float
) -> str | None:
    """Check key ID, timestamp skew and signature (5.4.2 step 3).

    Returns ``None`` when the request is authentic, else the failure reason.
    ``now`` is the process clock (``time.time()``, Appendix A, A-11).
    """
    kid_ok = KID_RE.fullmatch(key_id) is not None
    key = ring.get(key_id) if kid_ok else None
    expected = compute(key if key is not None else _DUMMY_KEY, key_id, timestamp, body)

    if not kid_ok:
        return REASON_MALFORMED
    ts_ok = TIMESTAMP_RE.fullmatch(timestamp) is not None
    sig_ok = SIGNATURE_RE.fullmatch(signature) is not None
    if not ts_ok or not sig_ok:
        return REASON_MALFORMED
    if key is None:
        return REASON_UNKNOWN_KID
    if abs(now - int(timestamp)) > INTAKE_SKEW_WINDOW_S:
        return REASON_SKEW
    presented = signature[len(SIGNATURE_PREFIX):]
    if not hmac.compare_digest(presented.encode("ascii"), expected.encode("ascii")):
        return REASON_BAD_SIGNATURE
    return None
