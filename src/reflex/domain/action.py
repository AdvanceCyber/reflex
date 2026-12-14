"""The action snapshot (spec 3.2, 4.2 T1) [REQ-CISO-003].

At proposal (T1) the run stores an immutable ``action`` object

``{"srcip", "agent_id", "agent_name", "block_duration_s", "playbook_version_id"}``

with ``srcip`` in canonical :mod:`ipaddress` form (IPv4 for an IPv4-mapped
address) and ``action_digest`` = SHA-256 of its RFC 8785 serialisation. The
``runs_guard`` trigger rejects any UPDATE of either column (3.3). The card,
the page, the dispatch JWT and the rollback use only the snapshot; revalidation
(10.3) compares against it. ``agent_name`` is alert-derived text: it is shown
only through :func:`reflex.domain.text.untrusted`.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Mapping
from typing import Any, Final

import rfc8785

from reflex.constants import AGENT_ID_RE, BLOCK_DURATION_MAX_S, BLOCK_DURATION_MIN_S
from reflex.domain.ip import IPAddress, canonical

ACTION_KEYS: Final = frozenset(
    {"srcip", "agent_id", "agent_name", "block_duration_s", "playbook_version_id"}
)
AGENT_NAME_MAX: Final = 256


class ActionError(ValueError):
    """The snapshot values are not storable."""


def build(srcip: str | IPAddress, agent_id: str, agent_name: str, block_duration_s: int,
          playbook_version_id: uuid.UUID | str) -> dict[str, Any]:
    """The snapshot object of REQ-CISO-003, validated."""
    if not isinstance(agent_id, str) or not AGENT_ID_RE.fullmatch(agent_id):
        raise ActionError("agent_id must be 3-5 digits")
    if not isinstance(agent_name, str) or not 1 <= len(agent_name) <= AGENT_NAME_MAX:
        raise ActionError(f"agent_name must be 1-{AGENT_NAME_MAX} characters")
    if isinstance(block_duration_s, bool) or not isinstance(block_duration_s, int) \
            or not BLOCK_DURATION_MIN_S <= block_duration_s <= BLOCK_DURATION_MAX_S:
        raise ActionError("block_duration_s out of range")
    return {
        "srcip": str(canonical(srcip)),
        "agent_id": agent_id,
        "agent_name": agent_name,
        "block_duration_s": block_duration_s,
        "playbook_version_id": str(uuid.UUID(str(playbook_version_id))),
    }


def digest(action: Mapping[str, Any]) -> bytes:
    """SHA-256 over the RFC 8785 form of the snapshot (32 bytes)."""
    return hashlib.sha256(rfc8785.dumps(dict(action))).digest()


def is_complete(action: Any) -> bool:
    """``True`` when ``action`` has exactly the snapshot keys (revalidation reads it)."""
    return isinstance(action, Mapping) and set(action) == ACTION_KEYS
