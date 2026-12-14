"""Act dispatch: token, nonce, delivery, kill switch and the DSP-008 sweep (spec 4.2 T5, T6,
T10; 4.3; 4.4; 5.5.1; 5.5.2; 5.5.4) [REQ-DSP-001..006, REQ-DSP-008, REQ-RB-004,
REQ-CISO-005, REQ-CISO-026, REQ-SEC-016, REQ-PERF-002].

**Token (5.5.1, 5.5.2).** Header bytes exactly ``{"alg":"HS256","typ":"JWT"}``
(no ``kid``). ``payload_text = rfc8785.dumps(claims)``; the token is
``PyJWS().encode(payload_text, dispatch key, "HS256")``. ``claims_json`` (stored in
``nonces.claims_json``) is the JCS text of the claims minus ``rollback_token``,
so the token can be rebuilt byte-identical from ``claims_json`` and the
recomputed rollback token (:func:`rebuild_token`; AT-043 replay driver and
``reflex security leak-export``). No token, signature or rollback token is
stored or logged anywhere.

**T5 / T6 (one transaction, :func:`prepare_act`).** Run row ``FOR UPDATE``, then
the approval row; the run must still be ``approved``. Then, in database time:

- decision older than 60 s → T6 ``dispatch_blocked(stale_approval)`` and the 6.7
  notice `[REQ-CISO-005]`;
- otherwise the kill switch on (``dispatch_enabled`` not true, ``integrity_failed``
  true or ``test_agent_gate.failed`` true, re-read in this transaction so a
  toggle takes effect at the next 1 s poll) → T6 ``dispatch_blocked(dispatch_disabled)``
  `[REQ-DSP-005]`;
- otherwise T5: the snapshot's ``agent_id`` and ``srcip`` and the manifest's
  ``act_webhook`` are validated before anything is signed `[REQ-SEC-016]`; the
  act nonce (``jti`` = 192 random bits) and ``claims_json`` are inserted, the run
  becomes ``dispatched`` with ``dispatched_at``, the provisional
  ``block_expires_at = now() + block_duration_s`` and ``rollback_key_id`` = the
  active rollback kid, the card shows "Dispatched at …", and
  ``dispatch_attempted`` is appended (lock last). The HTTP request starts only
  after this commit `[REQ-DSP-003, critic N-L7]`.

A snapshot that fails validation raises :class:`DispatchError`; the caller rolls
the transaction back, nothing is signed or sent, and the run stays ``approved``
until the sweep blocks it as a stale approval 60 s after its decision.

**Delivery (4.4, :func:`deliver`).** ``POST <REFLEX_ENGINE_BASE_URL><act_webhook>``,
body ``{}``, ``Authorization: Bearer <token>``, ``Content-Type: application/json``,
through an ``httpx.AsyncClient(timeout=10.0, follow_redirects=False)``. Up to
three attempts with the same token; attempt 2 starts 2 s after attempt 1 ends,
attempt 3 5 s after attempt 2 ends, and an attempt starts only while
``now < exp − 10 s``. Delivered only on 202 with a JSON body equal to
``{"status":"accepted"}``. Retried: connect errors, timeouts, 5xx and any other
2xx (``unexpected_2xx``, ``empty_body`` or ``body_mismatch``, A-52). Any other
status (4xx, and a 3xx, which is never followed) ends delivery. Every attempt
writes a ``dispatch_attempts`` row in its own short transaction; 401, 403, 409
and 422 also append ``dispatch_refused_by_engine`` `[REQ-DSP-006]`.

**End of delivery without delivery** (:func:`finish_undelivered`): one
transaction locks the run and reads ``nonce_claims``. Unclaimed and still
``dispatched`` → T10 ``dispatch_failed`` (``engine_refused`` after a refusal,
otherwise ``retries_exhausted``) with the card edit and the notice. An accepted
claim → no change: the callback timer owns the run `[REQ-DSP-004]`. A new
``jti`` is never minted for the same approval.

**DSP-008 sweep** (:func:`sweep`, startup and every tick): ``approved`` runs
decided more than 60 s ago → T6 ``stale_approval``; ``dispatched`` runs whose act
nonce has no accepted claim and ``expires_at + 30 s <= now()`` → T10
``unclaimed_expired``. Each transition locks the run row and re-checks under it,
so a claim that commits first always wins (``runs_guard`` backs this up).

Rollback dispatch (T14 to T17, :mod:`reflex.services.rollback`) reuses the token
code with ``purpose = "rollback"`` and this delivery loop; it passes its own
end-of-delivery step (T16/T17 instead of T10) as ``finish``.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import math
import secrets
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final

import httpx
import jwt
import psycopg
import rfc8785
from psycopg import sql
from psycopg_pool import AsyncConnectionPool

from reflex import logs
from reflex.constants import (
    ACTOR_DISPATCHER,
    ACTOR_SCHEDULER,
    AGENT_ID_RE,
    APPROVAL_APPROVED,
    DISPATCH_FRESHNESS_S,
    DISPATCH_HTTP_TIMEOUT_S,
    DISPATCH_MAX_ATTEMPTS,
    DISPATCH_MIN_REMAINING_S,
    DISPATCH_RETRY_DELAYS_S,
    DISPATCH_TOKEN_LIFETIME_S,
    DISPATCH_TOKEN_NBF_BACKDATE_S,
    EV_DISPATCH_ATTEMPTED,
    EV_DISPATCH_BLOCKED,
    EV_DISPATCH_FAILED,
    EV_DISPATCH_REFUSED_BY_ENGINE,
    NONCE_SWEEP_GRACE_S,
    PURPOSE_ACT,
    PURPOSE_ROLLBACK,
    RUN_APPROVED,
    RUN_DISPATCH_BLOCKED,
    RUN_DISPATCH_FAILED,
    RUN_DISPATCHED,
)
from reflex.crypto import rollback_token
from reflex.crypto.keyring import KeyRing
from reflex.db.tx import lock_approval_async, lock_run_async
from reflex.domain import manifest as manifest_mod
from reflex.domain.ip import canonical
from reflex.domain.states import require_transition
from reflex.ledger.append import LedgerAppendError, append_events_async
from reflex.ledger.canonical import format_timestamp, uuid_text
from reflex.ledger.events import Event
from reflex.services.clock import db_now_async, now_sql
from reflex.services.proposal import load_switches_async
from reflex.telegram import cards

log = logging.getLogger("reflex.dispatch")

ISSUER: Final = "reflex"
AUDIENCES: Final = {PURPOSE_ACT: "reflex-p1-act", PURPOSE_ROLLBACK: "reflex-p1-rollback"}
HEADER_BYTES: Final = b'{"alg":"HS256","typ":"JWT"}'
HEADER_SEGMENT: Final = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"  # b64url(HEADER_BYTES)
JTI_BYTES: Final = 24  # secrets.token_urlsafe(24): 32 characters, 192 bits
CLAIM_KEYS: Final = frozenset({
    "iss", "aud", "jti", "iat", "nbf", "exp", "run_id", "purpose", "incident_id", "tenant",
    "agent_id", "srcip", "block_until", "approver", "rollback_token",
})
APPROVER_KEYS: Final = frozenset({"id", "telegram_user_id", "channel", "decided_at"})
ACCEPTED_BODY: Final = {"status": "accepted"}
REFUSED_BY_ENGINE_STATUSES: Final = frozenset({401, 403, 409, 422})
REQUEST_BODY: Final = b"{}"
SWEEP_BATCH: Final = 100

# dispatch_attempts.outcome (3.2, 4.4).
OUT_ACCEPTED: Final = "accepted"
OUT_REFUSED: Final = "refused"
OUT_RETRYABLE: Final = "retryable"
OUT_UNEXPECTED_2XX: Final = "unexpected_2xx"
OUT_NETWORK_ERROR: Final = "network_error"
OUT_TIMEOUT: Final = "timeout"
RETRY_OUTCOMES: Final = frozenset({OUT_RETRYABLE, OUT_UNEXPECTED_2XX, OUT_NETWORK_ERROR,
                                   OUT_TIMEOUT})

# Reasons (3.8).
REASON_STALE: Final = "stale_approval"
REASON_DISABLED: Final = "dispatch_disabled"
REASON_EXHAUSTED: Final = "retries_exhausted"
REASON_REFUSED: Final = "engine_refused"
REASON_UNCLAIMED: Final = "unclaimed_expired"

# 6.7 notices (prefix "Reflex notice: ").
NOTICE_PREFIX: Final = "Reflex notice: "
FAILED_NOTICE: Final = ("dispatch of {srcip} on {agent_id} failed ({reason}). No action was"
                        " taken. Run {short}.")
STALE_NOTICE: Final = ("approved block of {srcip} was not dispatched: the approval is older"
                       " than 60 s.")


class DispatchError(ValueError):
    """The run's snapshot, manifest or claims cannot be signed (REQ-SEC-016). No key material."""


# --------------------------------------------------------------------------
# Validation and URL (REQ-SEC-016)
# --------------------------------------------------------------------------
def validate_agent_id(value: Any) -> str:
    """``^[0-9]{3,5}$`` and not ``000``, checked before the value enters a claim."""
    if not isinstance(value, str) or not AGENT_ID_RE.fullmatch(value) or value == "000":
        raise DispatchError("agent_id must be 3-5 digits and not 000")
    return value


def validate_srcip(value: Any) -> str:
    """A canonical :mod:`ipaddress` text (IPv4 for IPv4-mapped), checked before signing."""
    if not isinstance(value, str):
        raise DispatchError("srcip must be a string")
    try:
        text = str(canonical(value))
    except ValueError:
        raise DispatchError("srcip is not an IP address") from None
    if text != value:
        raise DispatchError("srcip is not in canonical form")
    return value


def engine_url(base_url: str, manifest: Mapping[str, Any] | str, purpose: str) -> str:
    """``<REFLEX_ENGINE_BASE_URL><webhook path>``; the path is validated first (REQ-PB-001).

    The base URL comes from configuration only (validated by
    :func:`reflex.config.load_settings`); the manifest only names a path matching
    ``^/webhook/reflex-[a-z0-9-]+$``, so ``//evil.example`` or ``https://x`` never
    reach URL construction.
    """
    try:
        loaded = manifest_mod.load(manifest)
    except manifest_mod.ManifestError as exc:
        raise DispatchError(f"playbook manifest rejected: {exc}") from None
    path = loaded.act_webhook if purpose == PURPOSE_ACT else loaded.rollback_webhook
    if not manifest_mod.WEBHOOK_RE.fullmatch(path):  # defence in depth; load() checked it
        raise DispatchError("webhook path rejected")
    if not isinstance(base_url, str) or not base_url.startswith(("http://", "https://")) \
            or base_url.endswith("/"):
        raise DispatchError("engine base URL is not a plain configured base URL")
    return base_url + path


# --------------------------------------------------------------------------
# Token (5.5.1, 5.5.2)
# --------------------------------------------------------------------------
def new_jti() -> str:
    """A fresh dispatch nonce: 32 base64url characters, 192 random bits (REQ-DSP-003)."""
    return secrets.token_urlsafe(JTI_BYTES)


def epoch_seconds(value: dt.datetime) -> int:
    """``floor(extract(epoch from value))``."""
    return math.floor(value.timestamp())


def _is_b64url(text: str) -> bool:
    return all(c.isascii() and (c.isalnum() or c in "-_") for c in text)


def build_claims(*, purpose: str, jti: str, iat: int, run_id: uuid.UUID | str,
                 incident_id: uuid.UUID | str, tenant_id: uuid.UUID | str, tenant_slug: str,
                 agent_id: str, srcip: str, block_until: int, approver: Mapping[str, Any],
                 rb_token: str) -> dict[str, Any]:
    """The 5.5.1 claim set, every claim present, values validated (``rb_token`` = 5.5.4)."""
    if purpose not in AUDIENCES:
        raise DispatchError("purpose must be act or rollback")
    if not isinstance(jti, str) or not 22 <= len(jti) <= 64 or not _is_b64url(jti):
        raise DispatchError("jti must be 22-64 base64url characters")
    for name, value in (("iat", iat), ("block_until", block_until)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise DispatchError(f"{name} must be an integer")
    if not isinstance(rb_token, str) or not rollback_token.TOKEN_RE.fullmatch(rb_token):
        raise DispatchError("rollback_token must be 64 lowercase hex characters")
    if set(approver) != APPROVER_KEYS:
        raise DispatchError("approver must carry exactly id, telegram_user_id, channel,"
                            " decided_at")
    telegram_user_id = approver["telegram_user_id"]
    if telegram_user_id is not None and (isinstance(telegram_user_id, bool)
                                         or not isinstance(telegram_user_id, int)):
        raise DispatchError("approver.telegram_user_id must be an integer or null")
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCES[purpose],
        "jti": jti,
        "iat": iat,
        "nbf": iat - DISPATCH_TOKEN_NBF_BACKDATE_S,
        "exp": iat + DISPATCH_TOKEN_LIFETIME_S,
        "run_id": uuid_text(run_id),
        "purpose": purpose,
        "incident_id": uuid_text(incident_id),
        "tenant": {"id": uuid_text(tenant_id), "slug": str(tenant_slug)},
        "agent_id": validate_agent_id(agent_id),
        "srcip": validate_srcip(srcip),
        "block_until": block_until,
        "approver": {
            "id": uuid_text(approver["id"]),
            "telegram_user_id": telegram_user_id,
            "channel": str(approver["channel"]),
            "decided_at": str(approver["decided_at"]),
        },
    }
    claims["rollback_token"] = rb_token
    return claims


def claims_json(claims: Mapping[str, Any]) -> str:
    """``rfc8785.dumps(claims minus "rollback_token")``, stored in ``nonces.claims_json``."""
    return rfc8785.dumps({k: v for k, v in claims.items() if k != "rollback_token"}
                         ).decode("utf-8")


def encode_token(claims: Mapping[str, Any], key: bytes) -> str:
    """The compact HS256 JWS of ``rfc8785.dumps(claims)`` with the fixed header bytes."""
    if set(claims) != CLAIM_KEYS:
        raise DispatchError("claim set is not the 5.5.1 set")
    if not isinstance(key, bytes) or not key:
        raise DispatchError("dispatch key must be non-empty bytes")
    compact = jwt.api_jws.PyJWS().encode(rfc8785.dumps(dict(claims)), key, algorithm="HS256")
    if compact.split(".", 1)[0] != HEADER_SEGMENT:  # PyJWT header layout pinned (5.5.2)
        raise DispatchError('PyJWT produced a header other than {"alg":"HS256","typ":"JWT"}')
    return compact


def rebuild_token(stored_claims_json: str, rb_token: str, key: bytes) -> str:
    """5.5.2 reconstruction: the byte-identical token from ``claims_json`` and ``rb_token``."""
    claims = json.loads(stored_claims_json)
    if not isinstance(claims, dict) or "rollback_token" in claims:
        raise DispatchError("claims_json is not a stored claim set")
    claims["rollback_token"] = rb_token
    return encode_token(claims, key)


# --------------------------------------------------------------------------
# Shared SQL and transition helpers
# --------------------------------------------------------------------------
_RUN_CONTEXT_SQL: Final = (
    "SELECT t.slug, pv.manifest, ap.telegram_user_id"
    " FROM reflex.runs r JOIN reflex.tenants t ON t.id = r.tenant_id"
    " JOIN reflex.playbook_versions pv ON pv.id = r.playbook_version_id"
    " JOIN reflex.approvals a ON a.run_id = r.id"
    " LEFT JOIN reflex.approvers ap ON ap.id = a.decided_by_approver_id"
    " WHERE r.id = %s"
)
_NONCE_SQL: Final = (
    "INSERT INTO reflex.nonces (tenant_id, run_id, purpose, rollback_cycle, attempt, jti,"
    " claims_json, issued_at, expires_at)"
    " VALUES (%s, %s, %s, 1, 1, %s, %s, %s, to_timestamp(%s)) RETURNING id"
)
_DISPATCH_RUN_SQL: Final = (
    "UPDATE reflex.runs SET state = 'dispatched', dispatched_at = %s, block_expires_at = %s,"
    " rollback_key_id = %s WHERE id = %s"
)
_BLOCK_RUN_SQL: Final = (
    "UPDATE reflex.runs SET state = 'dispatch_blocked', state_reason = %s WHERE id = %s"
)
_FAIL_RUN_SQL: Final = (
    "UPDATE reflex.runs SET state = 'dispatch_failed', state_reason = %s WHERE id = %s"
)
_CARD_SQL: Final = (
    "SELECT id, desired_text FROM reflex.telegram_messages"
    " WHERE run_id = %s AND kind = 'card' FOR UPDATE"
)
_CARD_EDIT_SQL: Final = (
    "UPDATE reflex.telegram_messages SET desired_text = %s, desired_buttons = '[]'::jsonb,"
    " desired_version = desired_version + 1, priority = 0, next_attempt_at = now(),"
    " updated_at = now() WHERE id = %s"
)
_NOTICE_SQL: Final = (
    "INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id, desired_text, priority)"
    " VALUES (%s, 'notice', %s, %s, 2)"
)
_ACT_NONCE_SQL: Final = (
    "SELECT id, expires_at FROM reflex.nonces WHERE run_id = %s AND purpose = 'act'"
)
_CLAIMED_SQL: Final = (
    "SELECT 1 FROM reflex.nonce_claims WHERE nonce_id = %s AND outcome = 'accepted'"
)
_ATTEMPT_COUNT_SQL: Final = "SELECT count(*) FROM reflex.dispatch_attempts WHERE nonce_id = %s"
_ATTEMPT_SQL: Final = (
    "INSERT INTO reflex.dispatch_attempts (tenant_id, nonce_id, attempt, started_at,"
    " finished_at, http_status, outcome, error_class) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
)


def short_run(run_id: Any) -> str:
    """``<run_id short>``: the first 8 hex characters of the run UUID (6.7)."""
    return uuid_text(run_id).replace("-", "")[:8]


async def _edit_card(conn: psycopg.AsyncConnection, run_id: Any, status: str) -> None:
    cur = await conn.execute(_CARD_SQL, (run_id,))
    card = await cur.fetchone()
    if card is not None:
        await conn.execute(_CARD_EDIT_SQL, (cards.with_status(card[1], status), card[0]))


async def _notice(conn: psycopg.AsyncConnection, tenant_id: Any, chat_id: int,
                  text: str) -> None:
    await conn.execute(_NOTICE_SQL, (tenant_id, chat_id, NOTICE_PREFIX + text))


def _snapshot(run: Mapping[str, Any]) -> Mapping[str, Any]:
    action = run.get("action")
    return action if isinstance(action, Mapping) else {}


async def block_run(conn: psycopg.AsyncConnection, run: Mapping[str, Any],
                    approval: Mapping[str, Any], reason: str, *, chat_id: int,
                    actor_id: str) -> None:
    """T6 in the caller's transaction (run and approval locked, state ``approved``)."""
    require_transition(run["state"], RUN_DISPATCH_BLOCKED)
    await conn.execute(_BLOCK_RUN_SQL, (reason, run["id"]))
    await _edit_card(conn, run["id"], cards.dispatch_blocked_status(reason))
    if reason == REASON_STALE:
        srcip = str(_snapshot(run).get("srcip") or run["srcip"])
        await _notice(conn, run["tenant_id"], chat_id, STALE_NOTICE.format(srcip=srcip))
    await append_events_async(conn, Event(
        event_type=EV_DISPATCH_BLOCKED, tenant_id=run["tenant_id"], actor_type="system",
        actor_id=actor_id, subject={"run_id": run["id"]},
        payload={"reason": reason, "decided_at": format_timestamp(approval["decided_at"])},
    ))


async def fail_run(conn: psycopg.AsyncConnection, run: Mapping[str, Any], nonce_id: Any,
                   reason: str, attempts: int, *, chat_id: int, actor_id: str) -> None:
    """T10 in the caller's transaction (run locked, ``dispatched``, act nonce unclaimed)."""
    require_transition(run["state"], RUN_DISPATCH_FAILED)
    await conn.execute(_FAIL_RUN_SQL, (reason, run["id"]))
    await _edit_card(conn, run["id"], cards.dispatch_failed_status(reason))
    snapshot = _snapshot(run)
    await _notice(conn, run["tenant_id"], chat_id, FAILED_NOTICE.format(
        srcip=snapshot.get("srcip") or run["srcip"],
        agent_id=snapshot.get("agent_id") or run["agent_id"],
        reason=reason, short=short_run(run["id"])))
    await append_events_async(conn, Event(
        event_type=EV_DISPATCH_FAILED, tenant_id=run["tenant_id"], actor_type="system",
        actor_id=actor_id, subject={"run_id": run["id"]},
        payload={"nonce_id": uuid_text(nonce_id), "purpose": PURPOSE_ACT, "reason": reason,
                 "attempts": attempts},
    ))


# --------------------------------------------------------------------------
# T5 / T6 (one transaction)
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Prepared:
    """A committed T5: everything delivery needs. The token never leaves this process."""

    run_id: str
    tenant_id: str
    nonce_id: str
    url: str
    bearer: str = field(repr=False)
    remaining_s: float  # exp − database now at T5
    srcip: str
    agent_id: str
    purpose: str = PURPOSE_ACT


@dataclass(frozen=True)
class Blocked:
    """A committed T6."""

    run_id: str
    reason: str


async def prepare_act(conn: psycopg.AsyncConnection, run_id: uuid.UUID | str, *,
                      dispatch_key: bytes, rollback_ring: KeyRing, base_url: str,
                      chat_id: int, test_mode: bool) -> Prepared | Blocked | None:
    """T5 or T6 for one run inside the caller's open transaction; ``None`` if not ``approved``.

    Raises :class:`DispatchError` (the caller rolls back) when the snapshot,
    the manifest or the approval cannot be signed.
    """
    run = await lock_run_async(conn, run_id)
    if run is None or run["state"] != RUN_APPROVED:
        return None
    approval = await lock_approval_async(conn, run["id"])
    if approval is None or approval["status"] != APPROVAL_APPROVED \
            or approval["decided_at"] is None:
        raise DispatchError("approved run without an approved approval")
    now = await db_now_async(conn, test_mode)
    if (now - approval["decided_at"]).total_seconds() > DISPATCH_FRESHNESS_S:
        await block_run(conn, run, approval, REASON_STALE, chat_id=chat_id,
                        actor_id=ACTOR_DISPATCHER)
        return Blocked(str(run["id"]), REASON_STALE)
    switches = await load_switches_async(conn)
    if not switches.kill_switch_off:
        await block_run(conn, run, approval, REASON_DISABLED, chat_id=chat_id,
                        actor_id=ACTOR_DISPATCHER)
        return Blocked(str(run["id"]), REASON_DISABLED)

    cur = await conn.execute(_RUN_CONTEXT_SQL, (run["id"],))
    context = await cur.fetchone()
    if context is None:
        raise DispatchError("run context missing")
    tenant_slug, manifest, telegram_user_id = context
    url = engine_url(base_url, manifest, PURPOSE_ACT)
    snapshot = _snapshot(run)
    agent_id = validate_agent_id(snapshot.get("agent_id"))
    srcip = validate_srcip(snapshot.get("srcip"))
    duration = snapshot.get("block_duration_s")
    if isinstance(duration, bool) or not isinstance(duration, int) or duration <= 0:
        raise DispatchError("snapshot block_duration_s is not a positive integer")
    if approval["decided_channel"] is None or approval["decided_by_approver_id"] is None:
        raise DispatchError("approval has no deciding approver")

    kid = rollback_ring.active
    rb_token = rollback_token.compute(rollback_ring.active_key, run["id"], srcip, agent_id)
    iat = epoch_seconds(now)
    exp = iat + DISPATCH_TOKEN_LIFETIME_S
    block_expires_at = now + dt.timedelta(seconds=duration)
    jti = new_jti()
    claims = build_claims(
        purpose=PURPOSE_ACT, jti=jti, iat=iat, run_id=run["id"],
        incident_id=run["incident_id"], tenant_id=run["tenant_id"], tenant_slug=tenant_slug,
        agent_id=agent_id, srcip=srcip, block_until=epoch_seconds(block_expires_at),
        approver={"id": approval["decided_by_approver_id"],
                  "telegram_user_id": None if telegram_user_id is None
                  else int(telegram_user_id),
                  "channel": approval["decided_channel"],
                  "decided_at": format_timestamp(approval["decided_at"])},
        rb_token=rb_token,
    )
    stored = claims_json(claims)
    bearer = encode_token(claims, dispatch_key)

    cur = await conn.execute(_NONCE_SQL, (run["tenant_id"], run["id"], PURPOSE_ACT, jti,
                                          stored, now, exp))
    nonce_id = (await cur.fetchone())[0]
    require_transition(run["state"], RUN_DISPATCHED)
    await conn.execute(_DISPATCH_RUN_SQL, (now, block_expires_at, kid, run["id"]))
    await _edit_card(conn, run["id"], cards.dispatched_status(now))
    await append_events_async(conn, Event(
        event_type=EV_DISPATCH_ATTEMPTED, tenant_id=run["tenant_id"], actor_type="system",
        actor_id=ACTOR_DISPATCHER, subject={"run_id": run["id"]},
        payload={"nonce_id": uuid_text(nonce_id), "purpose": PURPOSE_ACT,
                 "block_expires_at": format_timestamp(block_expires_at),
                 "rollback_key_id": kid},
    ))
    return Prepared(run_id=str(run["id"]), tenant_id=str(run["tenant_id"]),
                    nonce_id=str(nonce_id), url=url, bearer=bearer,
                    remaining_s=exp - now.timestamp(), srcip=srcip, agent_id=agent_id)


# --------------------------------------------------------------------------
# Delivery (4.4)
# --------------------------------------------------------------------------
def new_client() -> httpx.AsyncClient:
    """The dispatcher's HTTP client: 10 s timeout, redirects never followed (REQ-SEC-016)."""
    return httpx.AsyncClient(timeout=DISPATCH_HTTP_TIMEOUT_S, follow_redirects=False)


@dataclass(frozen=True)
class AttemptResult:
    """One HTTP attempt: ``dispatch_attempts`` values."""

    attempt: int
    started_at: dt.datetime
    finished_at: dt.datetime
    http_status: int | None
    outcome: str
    error_class: str | None


def classify(status: int, body: bytes) -> tuple[str, str | None]:
    """``(outcome, error_class)`` of one HTTP response (4.4, A-52)."""
    if 200 <= status <= 299:
        if status == 202 and body:
            try:
                parsed = json.loads(body)
            except ValueError:
                parsed = None
            if parsed == ACCEPTED_BODY:
                return OUT_ACCEPTED, None
        return OUT_UNEXPECTED_2XX, ("empty_body" if not body.strip() else "body_mismatch")
    if 500 <= status <= 599:
        return OUT_RETRYABLE, None
    return OUT_REFUSED, None  # 4xx, and 1xx/3xx (redirects are never followed)


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


async def _attempt(client: httpx.AsyncClient, prepared: Prepared, attempt: int
                   ) -> AttemptResult:
    started = _utcnow()
    status: int | None = None
    error_class: str | None = None
    try:
        response = await client.post(prepared.url, content=REQUEST_BODY, headers={
            "Authorization": "Bearer " + prepared.bearer,
            "Content-Type": "application/json",
        })
    except httpx.TimeoutException:
        outcome = OUT_TIMEOUT
    except httpx.TransportError:
        outcome = OUT_NETWORK_ERROR
    else:
        status = response.status_code
        outcome, error_class = classify(status, response.content)
    return AttemptResult(attempt, started, _utcnow(), status, outcome, error_class)


async def record_attempt(pool: AsyncConnectionPool, prepared: Prepared,
                         result: AttemptResult) -> None:
    """The attempt row (own short transaction), then the 401/403/409/422 ledger entry.

    A failing ledger append raises :class:`LedgerAppendError` after the attempt
    row is committed; the caller reports it (12.5.1) and finishes delivery.
    """
    async with pool.connection() as conn, conn.transaction():
        await conn.execute(_ATTEMPT_SQL, (prepared.tenant_id, prepared.nonce_id,
                                          result.attempt, result.started_at,
                                          result.finished_at, result.http_status,
                                          result.outcome, result.error_class))
    if result.http_status in REFUSED_BY_ENGINE_STATUSES:
        async with pool.connection() as conn, conn.transaction():
            await append_events_async(conn, Event(
                event_type=EV_DISPATCH_REFUSED_BY_ENGINE, tenant_id=prepared.tenant_id,
                actor_type="system", actor_id=ACTOR_DISPATCHER,
                subject={"run_id": prepared.run_id},
                payload={"nonce_id": prepared.nonce_id, "purpose": prepared.purpose,
                         "http_status": result.http_status},
            ))


@dataclass
class DeliveryOutcome:
    """What :func:`deliver` did; ``failed`` is the T10 reason when it applied one."""

    delivered: bool
    attempts: list[AttemptResult] = field(default_factory=list)
    failed: str | None = None
    claimed: bool = False
    append_failures: list[str | None] = field(default_factory=list)


async def finish_undelivered(conn: psycopg.AsyncConnection, prepared: Prepared, reason: str,
                             attempts: int, *, chat_id: int) -> tuple[bool, bool]:
    """End of delivery without delivery (one transaction): ``(failed, claimed)``."""
    run = await lock_run_async(conn, prepared.run_id)
    if run is None:
        return False, False
    cur = await conn.execute(_CLAIMED_SQL, (prepared.nonce_id,))
    if await cur.fetchone() is not None:
        return False, True  # the callback timer owns the run (REQ-DSP-004)
    if run["state"] != RUN_DISPATCHED:
        return False, False
    await fail_run(conn, run, prepared.nonce_id, reason, attempts, chat_id=chat_id,
                   actor_id=ACTOR_DISPATCHER)
    return True, False


Sleep = Callable[[float], Awaitable[None]]
#: The end-of-delivery step: ``(conn, prepared, reason, attempts, chat_id=) -> (failed, claimed)``.
Finish = Callable[..., Awaitable[tuple[bool, bool]]]


async def deliver(pool: AsyncConnectionPool, client: httpx.AsyncClient, prepared: Prepared, *,
                  chat_id: int, sleep: Sleep = asyncio.sleep,
                  clock: Callable[[], float] = time.monotonic,
                  finish: Finish = finish_undelivered) -> DeliveryOutcome:
    """4.4 delivery of a committed T5 (or T14); when it ends undelivered, ``finish`` runs in
    one transaction: T10 for an act (the default), T16/T17 for a rollback."""
    deadline = clock() + prepared.remaining_s - DISPATCH_MIN_REMAINING_S
    outcome = DeliveryOutcome(delivered=False)
    for number in range(1, DISPATCH_MAX_ATTEMPTS + 1):
        if number > 1:
            await sleep(DISPATCH_RETRY_DELAYS_S[number - 2])
        if clock() >= deadline:
            break
        result = await _attempt(client, prepared, number)
        outcome.attempts.append(result)
        try:
            await record_attempt(pool, prepared, result)
        except LedgerAppendError as exc:
            outcome.append_failures.append(exc.sqlstate)
            logs.log_event(log, "ledger_append_failed", logging.ERROR,
                           sqlstate=exc.sqlstate or "", context="dispatch_refused_by_engine",
                           run_id=prepared.run_id)
        logs.log_event(log, "dispatch_attempt", logging.INFO, run_id=prepared.run_id,
                       attempt=number, outcome=result.outcome,
                       http_status="" if result.http_status is None else result.http_status)
        if result.outcome == OUT_ACCEPTED:
            outcome.delivered = True
            return outcome
        if result.outcome not in RETRY_OUTCOMES:
            break
    last = outcome.attempts[-1].outcome if outcome.attempts else None
    reason = REASON_REFUSED if last == OUT_REFUSED else REASON_EXHAUSTED
    try:
        async with pool.connection() as conn, conn.transaction():
            failed, claimed = await finish(conn, prepared, reason, len(outcome.attempts),
                                           chat_id=chat_id)
    except LedgerAppendError as exc:
        outcome.append_failures.append(exc.sqlstate)
        logs.log_event(log, "ledger_append_failed", logging.ERROR, sqlstate=exc.sqlstate or "",
                       context="T10" if prepared.purpose == PURPOSE_ACT else "T16",
                       run_id=prepared.run_id)
        return outcome
    outcome.claimed = claimed
    if failed:
        outcome.failed = reason
        logs.log_event(log, "dispatch_failed", logging.WARNING, run_id=prepared.run_id,
                       purpose=prepared.purpose, reason=reason, attempts=len(outcome.attempts))
    return outcome


# --------------------------------------------------------------------------
# DSP-008 sweep (startup and every tick)
# --------------------------------------------------------------------------
def _stale_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT r.id FROM reflex.runs r JOIN reflex.approvals a ON a.run_id = r.id"
        " WHERE r.state = 'approved' AND a.decided_at < {now} - make_interval(secs => %s)"
        " ORDER BY a.decided_at, r.id LIMIT %s"
    ).format(now=now_sql(test_mode))


def _unclaimed_sql(test_mode: bool) -> sql.Composed:
    return sql.SQL(
        "SELECT r.id FROM reflex.runs r JOIN reflex.nonces n ON n.run_id = r.id"
        " AND n.purpose = 'act'"
        " WHERE r.state = 'dispatched' AND n.expires_at + make_interval(secs => %s) <= {now}"
        " AND NOT EXISTS (SELECT 1 FROM reflex.nonce_claims c WHERE c.nonce_id = n.id"
        "   AND c.outcome = 'accepted')"
        " ORDER BY n.expires_at, r.id LIMIT %s"
    ).format(now=now_sql(test_mode))


async def block_stale_one(conn: psycopg.AsyncConnection, run_id: Any, *, chat_id: int,
                          test_mode: bool, actor_id: str = ACTOR_SCHEDULER) -> bool:
    """T6 ``stale_approval`` for one run, re-checked under the run lock."""
    run = await lock_run_async(conn, run_id)
    if run is None or run["state"] != RUN_APPROVED:
        return False
    approval = await lock_approval_async(conn, run["id"])
    if approval is None or approval["decided_at"] is None:
        return False
    now = await db_now_async(conn, test_mode)
    if (now - approval["decided_at"]).total_seconds() <= DISPATCH_FRESHNESS_S:
        return False
    await block_run(conn, run, approval, REASON_STALE, chat_id=chat_id, actor_id=actor_id)
    return True


async def fail_unclaimed_one(conn: psycopg.AsyncConnection, run_id: Any, *, chat_id: int,
                             test_mode: bool, actor_id: str = ACTOR_SCHEDULER) -> bool:
    """T10 ``unclaimed_expired`` for one run, re-checked under the run lock (N-M1)."""
    run = await lock_run_async(conn, run_id)
    if run is None or run["state"] != RUN_DISPATCHED:
        return False
    cur = await conn.execute(_ACT_NONCE_SQL, (run["id"],))
    nonce = await cur.fetchone()
    if nonce is None:
        return False
    nonce_id, expires_at = nonce
    now = await db_now_async(conn, test_mode)
    if expires_at + dt.timedelta(seconds=NONCE_SWEEP_GRACE_S) > now:
        return False
    cur = await conn.execute(_CLAIMED_SQL, (nonce_id,))
    if await cur.fetchone() is not None:
        return False  # claimed: the callback timer owns it
    cur = await conn.execute(_ATTEMPT_COUNT_SQL, (nonce_id,))
    attempts = (await cur.fetchone())[0]
    await fail_run(conn, run, nonce_id, REASON_UNCLAIMED, attempts, chat_id=chat_id,
                   actor_id=actor_id)
    return True


@dataclass
class SweepOutcome:
    """Runs blocked (T6) and failed (T10); append failures as ``(run_id, sqlstate)``."""

    blocked: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    append_failures: list[tuple[str, str | None]] = field(default_factory=list)


async def sweep(pool: AsyncConnectionPool, *, chat_id: int, test_mode: bool,
                limit: int = SWEEP_BATCH) -> SweepOutcome:
    """The REQ-DSP-008 sweep: T6 stale approvals, then T10 unclaimed expired act nonces."""
    outcome = SweepOutcome()
    async with pool.connection() as conn:
        cur = await conn.execute(_stale_sql(test_mode), (DISPATCH_FRESHNESS_S, limit))
        stale = [str(r[0]) for r in await cur.fetchall()]
        cur = await conn.execute(_unclaimed_sql(test_mode), (NONCE_SWEEP_GRACE_S, limit))
        unclaimed = [str(r[0]) for r in await cur.fetchall()]
    for run_ids, step, bucket, context in (
        (stale, block_stale_one, outcome.blocked, "T6"),
        (unclaimed, fail_unclaimed_one, outcome.failed, "T10"),
    ):
        for run_id in run_ids:
            try:
                async with pool.connection() as conn, conn.transaction():
                    done = await step(conn, run_id, chat_id=chat_id, test_mode=test_mode)
            except LedgerAppendError as exc:
                logs.log_event(log, "ledger_append_failed", logging.ERROR,
                               sqlstate=exc.sqlstate or "", context=context, run_id=run_id)
                outcome.append_failures.append((run_id, exc.sqlstate))
                continue
            if done:
                bucket.append(run_id)
                logs.log_event(log, "dispatch_sweep", logging.WARNING, run_id=run_id,
                               transition=context)
    return outcome
