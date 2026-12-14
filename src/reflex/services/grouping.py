"""Incident group keys and the grouping lock (spec 5.4.4 step 1, 3.5) [REQ-INTAKE-005].

An alert with a valid srcip groups on ``srcip:<canonical ip>``; any other
alert groups on ``rule_agent:<rule.id>|<agent.id>``. The key is serialised per
tenant by ``pg_advisory_xact_lock(21063, hashtext(tenant_id || '|' ||
group_key))``, so two alerts of one group never open two incidents and an
identical redelivery always sees the first one's committed row.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

import psycopg

from reflex.constants import LOCK_CLASS_GROUPING
from reflex.db.tx import class_xact_lock_async
from reflex.domain.ip import IPAddress

GROUP_SRCIP: Final = "srcip"
GROUP_RULE_AGENT: Final = "rule_agent"


@dataclass(frozen=True)
class GroupKey:
    """How an alert groups: ``kind`` is ``srcip`` or ``rule_agent``."""

    kind: str
    srcip: IPAddress | None
    rule_agent_key: str | None

    @property
    def text(self) -> str:
        """``srcip:<ip>`` or ``rule_agent:<rule.id>|<agent.id>`` (5.4.4 step 1)."""
        if self.kind == GROUP_SRCIP:
            return f"{GROUP_SRCIP}:{self.srcip}"
        return f"{GROUP_RULE_AGENT}:{self.rule_agent_key}"


def group_key(srcip: IPAddress | None, rule_id: str, agent_id: str) -> GroupKey:
    """The group key of an alert; ``srcip`` is the valid canonical address or ``None``."""
    if srcip is not None:
        return GroupKey(kind=GROUP_SRCIP, srcip=srcip, rule_agent_key=None)
    return GroupKey(kind=GROUP_RULE_AGENT, srcip=None, rule_agent_key=f"{rule_id}|{agent_id}")


def lock_text(tenant_id: str, key: GroupKey) -> str:
    """The text hashed into the grouping lock: ``tenant_id || '|' || group_key``."""
    return f"{tenant_id}|{key.text}"


async def lock_group(conn: psycopg.AsyncConnection, tenant_id: str, key: GroupKey) -> None:
    """Take the transaction-scoped grouping lock for ``key`` in ``tenant_id``."""
    await class_xact_lock_async(conn, LOCK_CLASS_GROUPING, lock_text(tenant_id, key))
