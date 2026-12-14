"""Startup sweep of the worker (spec 4.5 step 3) [REQ-EXP-003, REQ-EXP-004, REQ-DSP-008].

Runs once, after ``LOCK_SCHEDULER`` is held and before anything polls or
dispatches, each item in its own transaction(s), in the spec order
(:data:`SWEEP_ORDER`):

1. ``test_agent_gate``: the 10.3 identity gate; a mismatch engages the
   act-only fail-closed path of 12.9 and the worker keeps running (WP-12);
2. ``expire_approvals``: overdue approvals expire (T4), so an approval whose
   deadline passed while Reflex was down is ``expired`` before any decision
   can reach it `[REQ-EXP-003]`;
3. ``dispatch_freshness``: the DSP-008 sweep, T6 stale approvals and T10
   unclaimed expired nonces (WP-14);
4. ``block_expiry``: overdue block expiries, T12 (WP-16); overdue
   ``rollback_pending`` stays for the dispatcher;
5. ``callback_timeouts``: T9 and T16 (WP-15, WP-16).

WP-10 provides item 2, WP-12 item 1, WP-14 item 3, WP-15 the T9 half of
item 5 and WP-16 item 4 and the T16 half of item 5, through the ``items``
mapping, in the fixed order above. A failing item is logged and the sweep
goes on: the scheduler tick repeats every item every 5 s, so nothing a failed
item left behind stays unprocessed.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Final

from reflex import logs
from reflex.services import callback, dispatch, expiry, rollback, test_agent_gate

log = logging.getLogger("reflex.sweep")

SWEEP_ORDER: Final = (
    "test_agent_gate",
    "expire_approvals",
    "dispatch_freshness",
    "block_expiry",
    "callback_timeouts",
)

SweepItem = Callable[[Any], Awaitable[None]]


async def sweep_expire_approvals(ctx: Any) -> None:
    """Item 2: T4 for every overdue approval; an append failure takes the 12.5.1 path."""
    outcome = await expiry.expire_due_approvals(ctx.pool, test_mode=ctx.test_mode)
    if outcome.append_failures:
        await ctx.append_failed(outcome.append_failures[0][1], "T4")


def wp10_items() -> dict[str, SweepItem]:
    """The sweep items this work package provides."""
    return {"expire_approvals": sweep_expire_approvals}


async def sweep_test_agent_gate(ctx: Any) -> None:
    """Item 1: the 10.3 identity gate; a mismatch engages 12.9 and the worker keeps running."""
    await test_agent_gate.gate_step(ctx)


def wp12_items() -> dict[str, SweepItem]:
    """The sweep items of WP-12."""
    return {"test_agent_gate": sweep_test_agent_gate}


async def sweep_dispatch_freshness(ctx: Any) -> None:
    """Item 3: the REQ-DSP-008 sweep, T6 stale approvals and T10 unclaimed expired nonces."""
    outcome = await dispatch.sweep(ctx.pool, chat_id=ctx.chat_id, test_mode=ctx.test_mode)
    if outcome.append_failures:
        await ctx.append_failed(outcome.append_failures[0][1], "dispatch_sweep")


def wp14_items() -> dict[str, SweepItem]:
    """The sweep items of WP-14."""
    return {"dispatch_freshness": sweep_dispatch_freshness}


async def sweep_callback_timeouts(ctx: Any) -> None:
    """Item 5: T9 for claimed acts whose callback is 180 s overdue (T16 joins at WP-16)."""
    outcome = await callback.callback_timeouts(ctx.pool, chat_id=ctx.chat_id,
                                               test_mode=ctx.test_mode)
    if outcome.append_failures:
        await ctx.append_failed(outcome.append_failures[0][1], "T9")


def wp15_items() -> dict[str, SweepItem]:
    """The sweep items of WP-15."""
    return {"callback_timeouts": sweep_callback_timeouts}


async def sweep_block_expiry(ctx: Any) -> None:
    """Item 4: T12 for blocks that became overdue while Reflex was down [REQ-RB-002].
    The ``rollback_pending`` runs this creates (and older due ones) stay for the
    dispatcher, which starts after the sweep (4.5 step 5)."""
    outcome = await rollback.block_expiries(ctx.pool, test_mode=ctx.test_mode)
    if outcome.append_failures:
        await ctx.append_failed(outcome.append_failures[0][1], "T12")


async def sweep_callback_and_rollback_timeouts(ctx: Any) -> None:
    """Item 5 in full: T9, then T16/T17 for rollback attempts 180 s overdue."""
    await sweep_callback_timeouts(ctx)
    outcome = await rollback.rollback_timeouts(ctx.pool, chat_id=ctx.chat_id,
                                               test_mode=ctx.test_mode)
    if outcome.append_failures:
        await ctx.append_failed(outcome.append_failures[0][1], "T16")


def wp16_items() -> dict[str, SweepItem]:
    """The sweep items of WP-16."""
    return {"block_expiry": sweep_block_expiry,
            "callback_timeouts": sweep_callback_and_rollback_timeouts}


def production_items() -> dict[str, SweepItem]:
    """Every sweep item built so far; ``reflex-worker`` runs these (order: SWEEP_ORDER)."""
    return {**wp10_items(), **wp12_items(), **wp14_items(), **wp15_items(), **wp16_items()}


async def run_startup_sweep(ctx: Any, items: Mapping[str, SweepItem] | None = None
                            ) -> dict[str, bool]:
    """Run the sweep; returns ``{item: succeeded}`` for the items present."""
    items = dict(wp10_items() if items is None else items)
    unknown = set(items) - set(SWEEP_ORDER)
    if unknown:
        raise ValueError(f"unknown sweep item(s): {sorted(unknown)}")
    results: dict[str, bool] = {}
    with logs.task("startup_sweep"):
        for name in SWEEP_ORDER:
            item = items.get(name)
            if item is None:
                continue
            try:
                await item(ctx)
                results[name] = True
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # the tick repeats every item; log and go on
                results[name] = False
                logs.log_event(log, "sweep_item_failed", logging.ERROR, item=name,
                               error=type(exc).__name__)
        logs.log_event(log, "startup_sweep_done", logging.INFO,
                       items=",".join(n for n, ok in results.items() if ok))
    return results
