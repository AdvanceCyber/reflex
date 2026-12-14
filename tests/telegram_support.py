"""Helpers for the Telegram tests (WP-17): real proposals, the real poller and outbox, the
mocked Bot API.

:func:`build` gives a machine app (real intake and T1, P1 enabled for agent 013),
a worker context on the same database and a :class:`TgHarness` holding the
production :class:`~reflex.telegram.poller.TelegramSubsystem`, its runtime,
poller and outbox, all talking to :class:`mocks.telegram_api.TelegramMock`
through an in-process transport. The bot token is generated at test time and
never written anywhere but the mock's expectation.
"""

from __future__ import annotations

import json
import secrets
import string
from dataclasses import dataclass, field
from typing import Any

from conftest import TEST_AGENT_ID
from mocks.telegram_api import BASE_URL, TelegramMock
from p1_support import MACHINE_ENV, enable_p1, post
from reflex.constants import TENANT_ZERO_ID
from reflex.crypto import keyring
from reflex.telegram import cards
from reflex.telegram.outbox import Outbox
from reflex.telegram.poller import Poller, TelegramSubsystem

APPROVER_TG = 1000000002  # the approval chat is the private chat with this user (6.0)
BOT_ID = 1000000001
OTHER_TG = 555123456


def fake_token(bot_id: int = BOT_ID) -> str:
    """A token-shaped test value generated now (``<bot id>:<35 characters>``)."""
    alphabet = string.ascii_letters + string.digits + "_-"
    return f"{bot_id}:" + "".join(secrets.choice(alphabet) for _ in range(35))


class FakeClock:
    """Monotonic clock for pacing and rate limits; ``sleep`` advances it instantly."""

    def __init__(self, start: float = 10_000.0) -> None:
        self.now = start
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


@dataclass
class TgHarness:
    machine: Any
    worker: Any  # conftest.WorkerHarness
    mock: TelegramMock
    sub: TelegramSubsystem
    clock: FakeClock
    poller: Poller = field(init=False)
    outbox: Outbox = field(init=False)

    def __post_init__(self) -> None:
        rt = self.sub.runtime(self.worker.ctx)
        rt.mono = self.clock
        self.poller = Poller(self.worker.ctx, rt, ring=self.sub.ring,
                             sync_connect=lambda: self.worker.db.connect("app"),
                             poll_timeout=0, wall=self.clock)
        self.outbox = Outbox(rt, test_mode=True, pacing_s=1.0, clock=self.clock,
                             sleep=self.clock.sleep)

    @property
    def rt(self):
        return self.sub.rt

    # -- database ----------------------------------------------------------------
    def query(self, text: str, params: tuple = ()) -> list[tuple]:
        return self.worker.query(text, params)

    def execute(self, text: str, params: tuple = ()) -> None:
        self.worker.execute(text, params)

    def state(self) -> dict:
        row = self.query("SELECT poller_status, update_offset, ignored_count, last_poll_at,"
                         " last_webhook_check_at FROM reflex.telegram_state")[0]
        return dict(zip(("status", "offset", "ignored", "last_poll_at", "webhook_checked"),
                        row, strict=True))

    def ledger(self, event_type: str | None = None) -> list[tuple]:
        return self.worker.events(event_type)

    def refusals(self) -> list[dict]:
        return [r[5] for r in self.ledger("decision_refused")]

    def decisions(self, run_id: str | None = None) -> list[tuple]:
        """``(decision, outcome, reason, channel, telegram_user_id, approver_id,
        presented_identifier, telegram_update_id)``."""
        where, params = ("WHERE run_id = %s", (run_id,)) if run_id else ("", ())
        return self.query(
            "SELECT decision, outcome, reason, channel, telegram_user_id, approver_id::text,"
            f" presented_identifier, telegram_update_id FROM reflex.decisions {where}"
            " ORDER BY decided_at, id", params)

    def notices(self) -> list[str]:
        return self.worker.notices()

    def mismatch_notices(self) -> list[str]:
        return [n for n in self.notices() if "did not send" in n]

    def run_state(self, run_id: str) -> str:
        return self.query("SELECT state FROM reflex.runs WHERE id = %s", (run_id,))[0][0]

    def card_row(self, run_id: str, kind: str = "card") -> dict:
        row = self.query(
            "SELECT id::text, message_id, desired_text, desired_buttons, desired_version,"
            " sent_version, priority, text_hashes, history_sha256, failed, attempts, last_error"
            " FROM reflex.telegram_messages WHERE run_id = %s AND kind = %s"
            " ORDER BY created_at DESC LIMIT 1", (run_id, kind))[0]
        keys = ("id", "message_id", "text", "buttons", "desired_version", "sent_version",
                "priority", "text_hashes", "history", "failed", "attempts", "last_error")
        return dict(zip(keys, row, strict=True))

    def approver(self, telegram_user_id: int = APPROVER_TG, *, tenant: str = TENANT_ZERO_ID,
                 name: str = "Alex", active: bool = True) -> str:
        return str(self.query(
            "INSERT INTO reflex.approvers (tenant_id, telegram_user_id, display_name,"
            " attest_2sv_at, attest_2sv_note, active, deactivated_at)"
            " VALUES (%s, %s, %s, now(), 'test attestation', %s,"
            " CASE WHEN %s THEN NULL ELSE now() END) RETURNING id",
            (tenant, telegram_user_id, name, active, active))[0][0])

    # -- flows --------------------------------------------------------------------
    async def proposal(self, srcip: str) -> str:
        await post(self.machine, srcip)
        return str(self.query("SELECT id FROM reflex.runs WHERE host(srcip) = %s"
                              " ORDER BY created_at DESC LIMIT 1", (srcip,))[0][0])

    async def block_run(self, srcip: str, state: str = "active", *,
                        affected_agents=("013",), notice: str | None = None) -> str:
        """A run inserted in ``state`` with its card rendered by the production renderer
        (and, with ``notice``, a Roll back notice as T9 / T17 write it)."""
        from conftest import insert_run
        from reflex.services import callback

        with self.worker.db.connect("app") as conn:
            run_id = insert_run(conn, state, srcip=srcip, affected_agents=affected_agents,
                                dispatched_at="2026-01-01T00:00:00Z")
        async with self.worker.pool.connection() as conn, conn.transaction():
            text, buttons = await cards.render_async(conn, run_id, test_mode=True)
            await conn.execute(
                "INSERT INTO reflex.telegram_messages (tenant_id, kind, run_id, chat_id,"
                " desired_text, desired_buttons, priority) VALUES (%s, 'card', %s, %s, %s,"
                " %s::jsonb, 1)", (TENANT_ZERO_ID, run_id, APPROVER_TG, text, json.dumps(buttons)))
            if notice is not None:
                run = {"id": run_id, "tenant_id": TENANT_ZERO_ID}
                await callback.rollback_notice(conn, run, notice, chat_id=APPROVER_TG)
        return run_id

    async def start(self) -> None:
        await self.sub.startup(self.worker.ctx)

    async def drain(self, limit: int = 50) -> list:
        """Run the outbox until nothing is due; the per-send results."""
        results = []
        for _ in range(limit):
            result = await self.outbox.send_one()
            if result.outcome in ("idle", "paused"):
                break
            results.append(result)
        return results

    def message_of(self, run_id: str, kind: str = "card", **override) -> dict:
        return self.mock.message(self.card_row(run_id, kind)["message_id"], **override)

    async def tap(self, run_id: str | None, action: str, *, from_id: Any = APPROVER_TG,
                  message: Any = "card", data: str | None = None, kind: str = "card",
                  from_user: Any = None) -> str | None:
        """One callback through the real poller; the answer text (or ``None``)."""
        if message == "card":
            message = self.message_of(run_id, kind)
        if data is None:
            data = f"rfx:{action}:{cards.button_ref(run_id)}"
        if from_user is None:
            from_user = {"id": from_id, "is_bot": False, "first_name": "Alex"}
        before = len(self.mock.answers())
        self.mock.add_callback(data, from_user=from_user, message=message)
        await self.poller.step()
        answers = self.mock.answers()
        assert len(answers) <= before + 1
        return answers[-1]["text"] if len(answers) == before + 1 else None


async def build(make_machine, make_worker, *, token: str | None = None,
                approver: bool = True, mock_options: dict | None = None,
                worker_env: dict | None = None, start: bool = True,
                pool_size: int = 3) -> TgHarness:
    machine = await make_machine(env=MACHINE_ENV, pool_size=2)
    enable_p1(machine.db)
    env = {"REFLEX_TELEGRAM_API_BASE": BASE_URL, "REFLEX_TEST_AGENT_ID": TEST_AGENT_ID}
    env.update(worker_env or {})
    worker = await make_worker(env=env, pool_size=pool_size)
    token = token if token is not None else fake_token()
    mock = TelegramMock(token=token or "unused", **(mock_options or {}))
    ring = keyring.parse(f"v1;active=k1;k1={secrets.token_urlsafe(32)}",
                         name="rollback_token_keyring")
    sub = TelegramSubsystem(token or None, ring, password="unused", transport=mock.transport(),
                            sync_connect=lambda: worker.db.connect("app"))
    h = TgHarness(machine=machine, worker=worker, mock=mock, sub=sub, clock=FakeClock())
    if approver:
        h.approver()
    if start:
        await h.start()
    return h


def buttons_json(*actions: str) -> str:
    return json.dumps([{"label": "x", "action": a, "ref": "x"} for a in actions])
