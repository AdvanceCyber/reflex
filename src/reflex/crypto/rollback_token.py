"""Stateless rollback token (spec 5.5.4, 5.3.1, 5.3.2) [REQ-RB-004, REQ-CISO-026].

``rollback_token = hex(HMAC-SHA256(key, "reflex-rollback-token-v1|" + run_id + "|"
+ srcip + "|" + agent_id))``, lowercase, where:

- ``key`` is the ASCII bytes of the ``REFLEX_ROLLBACK_TOKEN_KEY`` ring entry named
  by ``runs.rollback_key_id`` (A-10: the base64url string itself, not its
  decoded bytes); the active entry is recorded at act dispatch (T5) and every
  later computation uses the recorded entry, so rotation never breaks a run
  that is still blocking;
- ``run_id`` is the lowercase hyphenated UUID, ``srcip`` the snapshot's
  canonical address and ``agent_id`` the snapshot's agent ID.

The key is Reflex-only: n8n never holds it, so n8n cannot derive tokens; it
echoes the value it received in the dispatch JWT. Comparisons use
:func:`hmac.compare_digest`. Nothing here stores or logs a token.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import uuid
from typing import Final

from reflex.constants import AGENT_ID_RE
from reflex.crypto.keyring import KeyRing
from reflex.domain.ip import canonical

PREFIX: Final = "reflex-rollback-token-v1"
TOKEN_RE: Final = re.compile(r"[0-9a-f]{64}")


class RollbackTokenError(ValueError):
    """The inputs cannot produce a token (unknown kid or malformed run values)."""


def message(run_id: uuid.UUID | str, srcip: str, agent_id: str) -> bytes:
    """The HMAC message; the inputs are validated so no separator can be smuggled in."""
    try:
        run_text = str(run_id if isinstance(run_id, uuid.UUID) else uuid.UUID(str(run_id)))
    except ValueError:
        raise RollbackTokenError("run_id is not a UUID") from None
    if not isinstance(srcip, str):
        raise RollbackTokenError("srcip must be a string")
    try:
        if str(canonical(srcip)) != srcip:
            raise RollbackTokenError("srcip is not in canonical form")
    except ValueError:
        raise RollbackTokenError("srcip is not an IP address") from None
    if not isinstance(agent_id, str) or not AGENT_ID_RE.fullmatch(agent_id):
        raise RollbackTokenError("agent_id must be 3-5 digits")
    return f"{PREFIX}|{run_text}|{srcip}|{agent_id}".encode("ascii")


def compute(key: bytes, run_id: uuid.UUID | str, srcip: str, agent_id: str) -> str:
    """The 64-character lowercase hex token under ``key``."""
    if not isinstance(key, bytes) or not key:
        raise RollbackTokenError("key must be non-empty bytes")
    return hmac.new(key, message(run_id, srcip, agent_id), hashlib.sha256).hexdigest()


def for_run(ring: KeyRing, kid: str | None, run_id: uuid.UUID | str, srcip: str,
            agent_id: str) -> str:
    """The token of a run under its recorded ``rollback_key_id`` (5.3.2)."""
    if kid is None:
        raise RollbackTokenError("run has no rollback_key_id")
    key = ring.get(kid)
    if key is None:
        raise RollbackTokenError(f"rollback kid {kid} is not in the ring")
    return compute(key, run_id, srcip, agent_id)


def matches(presented: object, ring: KeyRing, kid: str | None, run_id: uuid.UUID | str,
            srcip: str, agent_id: str) -> bool:
    """Constant-time comparison of a presented token with the run's own computation.

    Any malformed input or an unknown kid compares unequal (5.3.2: "comparison
    fails").
    """
    if not isinstance(presented, str) or not TOKEN_RE.fullmatch(presented):
        return False
    try:
        expected = for_run(ring, kid, run_id, srcip, agent_id)
    except RollbackTokenError:
        return False
    return hmac.compare_digest(presented.encode("ascii"), expected.encode("ascii"))
