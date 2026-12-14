"""Run state machine: the transition table of spec section 4.2 [REQ-DATA-003].

The application checks every run state change against :data:`TRANSITIONS`
before it issues the UPDATE; the database trigger ``reflex.runs_guard``
(spec 3.3) holds the same pairs as the backstop. ``tests/domain`` asserts
that the two agree pair for pair (AT-017).

Each transition row names its spec ID (T1..T17, T3r), the states it leaves
and enters, and the ledger events it writes. ``T1`` creates the run (from no
state) and is therefore not an UPDATE and not in :data:`LEGAL_PAIRS`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from reflex.constants import (
    EV_APPROVAL_EXPIRED,
    EV_BLOCK_EXPIRY_TRIGGERED,
    EV_CALLBACK_RECEIVED,
    EV_CALLBACK_TIMEOUT,
    EV_DECISION_ACCEPTED,
    EV_DECISION_REFUSED,
    EV_DISPATCH_ATTEMPTED,
    EV_DISPATCH_BLOCKED,
    EV_DISPATCH_FAILED,
    EV_PROPOSAL_CREATED,
    EV_ROLLBACK_COMPLETED,
    EV_ROLLBACK_DISPATCHED,
    EV_ROLLBACK_FAILED,
    EV_ROLLBACK_REQUESTED,
    RUN_ACTIVE,
    RUN_APPROVED,
    RUN_CALLBACK_TIMEOUT,
    RUN_DENIED,
    RUN_DISPATCH_BLOCKED,
    RUN_DISPATCH_FAILED,
    RUN_DISPATCHED,
    RUN_EXPIRED,
    RUN_FAILED,
    RUN_PRE_DISPATCH_STATES,
    RUN_PROPOSED,
    RUN_ROLLBACK_DISPATCHED,
    RUN_ROLLBACK_FAILED,
    RUN_ROLLBACK_PENDING,
    RUN_ROLLED_BACK,
    RUN_STATES,
    RUN_TERMINAL_STATES,
)


class IllegalTransition(ValueError):
    """A run state change that the transition table does not allow."""

    def __init__(self, from_state: str | None, to_state: str) -> None:
        super().__init__(f"illegal_transition {from_state}->{to_state}")
        self.from_state = from_state
        self.to_state = to_state


class UnknownState(ValueError):
    """A string that is not one of the 14 run states."""


@dataclass(frozen=True)
class Transition:
    """One row of the spec 4.2 table.

    ``sources`` is empty only for T1 (the run is created in ``target``).
    ``events`` are the ledger event types the row may write, in order; where
    the table lists alternatives (for example T12's ``block_expiry_triggered``
    or ``rollback_requested``) each alternative is listed.
    """

    tid: str
    sources: frozenset[str]
    target: str
    events: tuple[str, ...]


TRANSITIONS: Final[tuple[Transition, ...]] = (
    Transition("T1", frozenset(), RUN_PROPOSED, (EV_PROPOSAL_CREATED,)),
    Transition("T2", frozenset({RUN_PROPOSED}), RUN_APPROVED, (EV_DECISION_ACCEPTED,)),
    Transition("T3", frozenset({RUN_PROPOSED}), RUN_DENIED, (EV_DECISION_ACCEPTED,)),
    Transition("T3r", frozenset({RUN_PROPOSED}), RUN_DENIED, (EV_DECISION_REFUSED,)),
    Transition("T4", frozenset({RUN_PROPOSED}), RUN_EXPIRED, (EV_APPROVAL_EXPIRED,)),
    Transition("T5", frozenset({RUN_APPROVED}), RUN_DISPATCHED, (EV_DISPATCH_ATTEMPTED,)),
    Transition("T6", frozenset({RUN_APPROVED}), RUN_DISPATCH_BLOCKED, (EV_DISPATCH_BLOCKED,)),
    Transition("T7", frozenset({RUN_DISPATCHED}), RUN_ACTIVE, (EV_CALLBACK_RECEIVED,)),
    Transition("T8", frozenset({RUN_DISPATCHED}), RUN_FAILED, (EV_CALLBACK_RECEIVED,)),
    Transition("T9", frozenset({RUN_DISPATCHED}), RUN_CALLBACK_TIMEOUT, (EV_CALLBACK_TIMEOUT,)),
    Transition("T10", frozenset({RUN_DISPATCHED}), RUN_DISPATCH_FAILED, (EV_DISPATCH_FAILED,)),
    Transition("T11", frozenset({RUN_CALLBACK_TIMEOUT}), RUN_ACTIVE, (EV_CALLBACK_RECEIVED,)),
    Transition("T11", frozenset({RUN_CALLBACK_TIMEOUT}), RUN_FAILED, (EV_CALLBACK_RECEIVED,)),
    Transition(
        "T12",
        frozenset({RUN_ACTIVE, RUN_CALLBACK_TIMEOUT, RUN_FAILED}),
        RUN_ROLLBACK_PENDING,
        (EV_BLOCK_EXPIRY_TRIGGERED, EV_ROLLBACK_REQUESTED),
    ),
    Transition(
        "T13", frozenset({RUN_ROLLBACK_FAILED}), RUN_ROLLBACK_PENDING, (EV_ROLLBACK_REQUESTED,)
    ),
    Transition(
        "T14",
        frozenset({RUN_ROLLBACK_PENDING}),
        RUN_ROLLBACK_DISPATCHED,
        (EV_ROLLBACK_DISPATCHED,),
    ),
    Transition(
        "T15",
        frozenset({RUN_ROLLBACK_DISPATCHED}),
        RUN_ROLLED_BACK,
        (EV_CALLBACK_RECEIVED, EV_ROLLBACK_COMPLETED),
    ),
    Transition(
        "T16",
        frozenset({RUN_ROLLBACK_DISPATCHED}),
        RUN_ROLLBACK_PENDING,
        (EV_CALLBACK_RECEIVED, EV_DISPATCH_FAILED, EV_CALLBACK_TIMEOUT),
    ),
    Transition(
        "T17",
        frozenset({RUN_ROLLBACK_DISPATCHED}),
        RUN_ROLLBACK_FAILED,
        (EV_CALLBACK_RECEIVED, EV_DISPATCH_FAILED, EV_CALLBACK_TIMEOUT, EV_ROLLBACK_FAILED),
    ),
)

#: Every (from, to) pair an UPDATE of ``reflex.runs.state`` may make; the
#: same set ``reflex.runs_guard`` accepts (spec 3.3).
LEGAL_PAIRS: Final[frozenset[tuple[str, str]]] = frozenset(
    (source, t.target) for t in TRANSITIONS for source in t.sources
)

#: States from which ``block_expires_at`` and ``rollback_key_id`` are NOT NULL
#: (the two DDL CHECKs of ``reflex.runs``) [REQ-RB-001].
BLOCK_DEADLINE_STATES: Final[frozenset[str]] = frozenset(RUN_STATES) - frozenset(
    RUN_PRE_DISPATCH_STATES
)


def check_state(state: str) -> str:
    """Return ``state`` if it is a run state, else raise :class:`UnknownState`."""
    if state not in RUN_STATES:
        raise UnknownState(f"unknown run state {state!r}")
    return state


def is_legal(from_state: str, to_state: str) -> bool:
    """True if a run in ``from_state`` may move to ``to_state`` (both must be states)."""
    check_state(from_state)
    check_state(to_state)
    return (from_state, to_state) in LEGAL_PAIRS


def require_transition(from_state: str, to_state: str) -> None:
    """Raise :class:`IllegalTransition` unless ``from_state -> to_state`` is legal."""
    if not is_legal(from_state, to_state):
        raise IllegalTransition(from_state, to_state)


def transitions_for(from_state: str | None, to_state: str) -> tuple[Transition, ...]:
    """The table rows for one move; ``from_state`` ``None`` means run creation (T1)."""
    check_state(to_state)
    if from_state is not None:
        check_state(from_state)
    rows = tuple(
        t
        for t in TRANSITIONS
        if t.target == to_state
        and ((from_state is None and not t.sources) or from_state in t.sources)
    )
    if not rows:
        raise IllegalTransition(from_state, to_state)
    return rows


def targets_from(from_state: str) -> frozenset[str]:
    """Every state reachable in one step from ``from_state``."""
    check_state(from_state)
    return frozenset(to for (frm, to) in LEGAL_PAIRS if frm == from_state)


def is_terminal(state: str, affected_agents: tuple[str, ...] | list[str] = ()) -> bool:
    """Terminal per spec 4.1: the five fixed states, and ``failed`` with no affected agents."""
    check_state(state)
    if state in RUN_TERMINAL_STATES:
        return True
    return state == RUN_FAILED and len(affected_agents) == 0
