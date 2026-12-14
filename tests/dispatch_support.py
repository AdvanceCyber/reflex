"""Helpers for the dispatch tests (WP-14): approved runs, keys, a dispatcher on the harness.

:func:`approved_run` writes the rows a T2 commit leaves behind (incident,
alert, run with a real action snapshot and digest, approver, approved
approval, optional card) directly, so each test controls ``decided_at`` and
the snapshot exactly. Keys are generated at test time.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass, field

from conftest import TEST_AGENT_ID, TEST_AGENT_NAME, insert_run, new_key
from reflex.constants import TENANT_ZERO_ID
from reflex.crypto import keyring
from reflex.domain import action as action_mod

TELEGRAM_USER_ID = 424242
CARD = (
    "Reflex | ACTION: block {srcip} on reflex-test-01 (013) for 1h 00m, auto-unblock at"
    " dispatch + 1h 00m\n"
    "Status: APPROVED by Alex at 2026-12-13 10:00:00 UTC. Dispatching.\n"
    "Rule 101470 (level 12), agent reflex-test-01 (013)\n"
    "ACTION: block {srcip} on reflex-test-01 (013) for 1h 00m"
)
P1_VERSION_SQL = (
    "SELECT pv.id FROM reflex.playbook_versions pv JOIN reflex.playbooks p"
    " ON p.id = pv.playbook_id WHERE p.key = 'P1' AND pv.version = 1"
)


@dataclass
class Keys:
    """A dispatch key and a rollback ring (``k1`` active unless rotated), test-time values."""

    dispatch_text: str = field(default_factory=new_key, repr=False)
    rollback_entries: dict[str, str] = field(default_factory=lambda: {"k1": new_key()},
                                             repr=False)
    active: str = "k1"

    @property
    def dispatch_key(self) -> bytes:
        return self.dispatch_text.encode("ascii")

    @property
    def ring_text(self) -> str:
        entries = ";".join(f"{kid}={key}" for kid, key in self.rollback_entries.items())
        return f"v1;active={self.active};{entries}"

    @property
    def ring(self) -> keyring.KeyRing:
        return keyring.parse(self.ring_text)

    def rotate(self, kid: str) -> None:
        self.rollback_entries[kid] = new_key()
        self.active = kid


def approved_run(conn, srcip: str, *, decided_ago_s: float = 1.0, agent_id: str = TEST_AGENT_ID,
                 action: dict | None = None, card: bool = True, channel: str = "telegram",
                 block_duration_s: int = 3600) -> dict:
    """An ``approved`` run decided ``decided_ago_s`` seconds ago (database time).

    ``conn`` is a superuser connection (approver rows need no CLI here).
    Returns the IDs: run, approval, approver, incident.
    """
    pv_id = str(conn.execute(P1_VERSION_SQL).fetchone()[0])
    snapshot = action if action is not None else action_mod.build(
        srcip, agent_id, TEST_AGENT_NAME, block_duration_s, pv_id)
    digest = action_mod.digest(snapshot)
    run_id = insert_run(conn, "approved", srcip=srcip, agent_id=TEST_AGENT_ID,
                        action=json.dumps(snapshot), action_digest=digest,
                        rollback_key_id=None, block_expires_at=None,
                        rollback_next_attempt_at=None)
    approver_id = _approver(conn) or str(conn.execute(
        "INSERT INTO reflex.approvers (tenant_id, telegram_user_id, display_name,"
        " attest_2sv_at, attest_2sv_note) VALUES (%s, %s, 'Alex', now(), 'test approver')"
        " RETURNING id", (TENANT_ZERO_ID, TELEGRAM_USER_ID)).fetchone()[0])
    now = conn.execute("SELECT now()").fetchone()[0]
    decided_at = now - dt.timedelta(seconds=decided_ago_s)
    approval_id = str(conn.execute(
        "INSERT INTO reflex.approvals (tenant_id, run_id, status, created_at, deadline,"
        " decided_at, decided_by_approver_id, decided_channel)"
        " VALUES (%s, %s, 'approved', %s, %s, %s, %s, %s) RETURNING id",
        (TENANT_ZERO_ID, run_id, decided_at - dt.timedelta(seconds=30),
         decided_at + dt.timedelta(seconds=870), decided_at, approver_id, channel),
    ).fetchone()[0])
    incident_id = str(conn.execute("SELECT incident_id FROM reflex.runs WHERE id = %s",
                                   (run_id,)).fetchone()[0])
    if card:
        conn.execute(
            "INSERT INTO reflex.telegram_messages (tenant_id, kind, run_id, approval_id,"
            " chat_id, desired_text, desired_buttons, priority, sent_version, desired_version)"
            " VALUES (%s, 'card', %s, %s, 1000000002, %s, '[]'::jsonb, 0, 2, 2)",
            (TENANT_ZERO_ID, run_id, approval_id, CARD.format(srcip=srcip)))
    return {"run_id": run_id, "approval_id": approval_id, "approver_id": approver_id,
            "incident_id": incident_id, "decided_at": decided_at, "action": snapshot}


def _approver(conn) -> str | None:
    row = conn.execute("SELECT id FROM reflex.approvers WHERE telegram_user_id = %s AND active",
                       (TELEGRAM_USER_ID,)).fetchone()
    return None if row is None else str(row[0])


def enable_dispatch(harness, enabled: bool = True) -> None:
    harness.set_setting("dispatch_enabled", enabled)


class FakeTime:
    """A monotonic clock plus a sleep that advances it without waiting."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds
