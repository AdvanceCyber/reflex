"""Helpers for the decision tests (WP-13): real proposals and page decisions on one database.

:func:`build` gives a machine app (to create proposals through the real
intake and T1 path, with P1 enabled for test agent 013) and an operator app
over the same fresh database, so every decision in these tests acts on a run
that the production code proposed: action snapshot, digest, approval and
card row included.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from operator_support import OperatorClient, new_password
from p1_support import MACHINE_ENV, enable_p1, ledger, post
from reflex.constants import TENANT_ZERO_ID


@dataclass
class Approvals:
    """A machine app and an operator app sharing one database."""

    machine: Any
    operator: OperatorClient
    password: str = field(default_factory=new_password, repr=False)

    # -- database --------------------------------------------------------------
    def query(self, text: str, params: tuple = ()) -> list[tuple]:
        return self.operator.query(text, params)

    def execute(self, text: str, params: tuple = ()) -> None:
        self.operator.execute(text, params)

    def ledger(self, event_type: str | None = None) -> list[tuple]:
        """``(seq, event_type, actor_type, actor_id, subject, payload)`` in seq order."""
        return ledger(self.operator, event_type)

    def refusals(self, run_id: str | None = None) -> list[dict]:
        rows = self.ledger("decision_refused")
        return [r[5] for r in rows if run_id is None or r[4].get("run_id") == run_id]

    def decisions(self, run_id: str) -> list[tuple]:
        """``(decision, outcome, reason, channel, reflex_user_id, approver_id,
        presented_identifier, action_digest, decided_at)`` in time order."""
        return self.query(
            "SELECT decision, outcome, reason, channel, reflex_user_id::text, approver_id::text,"
            " presented_identifier, action_digest, decided_at FROM reflex.decisions"
            " WHERE run_id = %s ORDER BY decided_at, id", (run_id,))

    def run(self, run_id: str) -> dict:
        row = self.query(
            "SELECT r.state, r.state_reason, r.updated_at, a.status, a.decided_reason,"
            " a.decided_channel, a.decided_by_approver_id::text, a.decided_at"
            " FROM reflex.runs r JOIN reflex.approvals a ON a.run_id = r.id WHERE r.id = %s",
            (run_id,))[0]
        keys = ("state", "state_reason", "updated_at", "approval", "decided_reason",
                "decided_channel", "decided_by", "decided_at")
        return dict(zip(keys, row, strict=True))

    def card(self, run_id: str) -> tuple[str, list, int, int]:
        """``(desired_text, desired_buttons, desired_version, priority)`` of the run's card."""
        return self.query("SELECT desired_text, desired_buttons, desired_version, priority"
                          " FROM reflex.telegram_messages WHERE run_id = %s AND kind = 'card'",
                          (run_id,))[0]

    def approver_id(self, user_id: str, tenant: str = TENANT_ZERO_ID) -> str:
        return str(self.query("SELECT id FROM reflex.approvers WHERE user_id = %s"
                              " AND tenant_id = %s", (user_id, tenant))[0][0])

    # -- proposals and users ---------------------------------------------------
    async def proposal(self, srcip: str) -> dict[str, str]:
        """Post one alert for ``srcip``; return the new run's IDs and digest (hex)."""
        await post(self.machine, srcip)
        rows = self.query(
            "SELECT r.id::text, a.id::text, r.incident_id::text, encode(r.action_digest, 'hex')"
            " FROM reflex.runs r JOIN reflex.approvals a ON a.run_id = r.id"
            " WHERE host(r.srcip) = %s AND r.state = 'proposed'", (srcip,))
        assert len(rows) == 1, rows
        run_id, approval_id, incident_id, digest = rows[0]
        return {"run_id": run_id, "approval_id": approval_id, "incident_id": incident_id,
                "digest": digest}

    def approver(self, username: str, *, tenant: str = TENANT_ZERO_ID,
                 operator: bool = True) -> str:
        """An approver of ``tenant`` (tenant-zero operator too unless ``operator=False``)."""
        user_id, _ = self.operator.create_user(username, self.password, operator=operator,
                                               approver_of=(tenant,))
        return user_id

    async def signed_in(self, username: str):
        return await self.operator.signed_in(username, self.password)


async def build(make_machine, make_operator, *, operator_pool: int = 4, **p1) -> Approvals:
    """Machine and operator apps on the test database, P1 enabled for agent 013."""
    machine = await make_machine(env=MACHINE_ENV, pool_size=2)
    enable_p1(machine.db, **p1)
    operator = await make_operator(env=MACHINE_ENV, pool_size=operator_pool)
    return Approvals(machine=machine, operator=operator)


async def approve(client, run: str, token: str, digest: str, /, **extra):
    return await client.post(f"/runs/{run}/approve",
                             data={"csrf_token": token, "action_digest": digest, **extra})


async def deny(client, run: str, token: str, /, **extra):
    return await client.post(f"/runs/{run}/deny", data={"csrf_token": token, **extra})
