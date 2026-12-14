"""Machine-port routes (spec 5.2, 5.4) [REQ-INTAKE-001..006, REQ-SEC-003, REQ-CISO-018,
REQ-CISO-019, REQ-CISO-034].

``POST /api/v1/intake/wazuh`` follows the processing order of 5.4.2; every
step passes or returns at once, and steps 1 to 5 run before any database
access:

1. the three ``X-Reflex-*`` headers present and non-empty, else 401;
2. ``Content-Length`` ≤ 262,144 and a body read capped at 262,145 bytes, else 413;
3. key ID, timestamp skew (300 s, process clock) and HMAC, else 403;
4. strict JSON object, depth ≤ 64, else 422 ``fields:["body"]``;
5. ``manager.name`` bound to the key ID, else 403;
6. the 5.4.3 schema, else 422 with field names only;
7. ``rule.level`` below ``REFLEX_INTAKE_MIN_LEVEL``: 200 ``ignored``, no rows;
8. the 5.4.4 transaction: 202 new, 200 duplicate, 500 on any exception.

``POST /api/engine/claim`` and ``POST /api/engine/callback`` (5.6, 5.7) run the
5.5.5 profile: check 1 (``Authorization: Bearer <jwt>``, else 401 with
``WWW-Authenticate: Bearer``), then the 16 KiB body cap (413; the body is read and
discarded, only verified claims are used), then checks 2 to 6 (403). The claim's
custom claims are checked next (403, A-13); the callback's are 422 with field names
only. The transactions live in :mod:`reflex.services.claim` and
:mod:`reflex.services.callback`; any failure there is 500, and a ledger append
failure also sends the 12.5.1 integrity signal.

401 and 403 are never ledgered; each goes through the auth-failure sampler
(sampled line, ``auth_failures{route,reason}`` counter) `[REQ-CISO-018]`. An
accepted engine token counts ``auth_kid_used{engine,<kid>}`` (5.3.4).
"""

from __future__ import annotations

import logging
from typing import Final

import psycopg
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from reflex import logs
from reflex.crypto import intake_mac, jwt_profile
from reflex.ledger.append import LedgerAppendError
from reflex.ledger.verify import notify_append_failure_async
from reflex.services import callback, claim, intake
from reflex.web.common import (
    FORBIDDEN,
    PAYLOAD_TOO_LARGE,
    UNAUTHORIZED,
    content_length,
    error_response,
    internal_error,
    invalid_request,
    peer,
    read_body_capped,
)

log = logging.getLogger("reflex.intake")

INTAKE_BODY_LIMIT: Final = 262_144
INTAKE_ROUTE: Final = "intake"
INTAKE_CHANNEL: Final = "intake"
REASON_MISSING_HEADERS: Final = "missing_headers"
REASON_MANAGER_BINDING: Final = "manager_binding"

HEADER_KEY_ID: Final = "x-reflex-key-id"
HEADER_TIMESTAMP: Final = "x-reflex-timestamp"
HEADER_SIGNATURE: Final = "x-reflex-signature"

CLAIM_PATH: Final = "/api/engine/claim"
CALLBACK_PATH: Final = "/api/engine/callback"
ENGINE_BODY_LIMIT: Final = 16_384
CLAIM_ROUTE: Final = "claim"
CALLBACK_ROUTE: Final = "callback"
ENGINE_CHANNEL: Final = "engine"
REASON_CLAIM_CONTENT: Final = "bad_claim"
CLAIM_REFUSED: Final = {"error": "claim_refused"}
CALLBACK_REFUSED: Final = {"error": "callback_refused"}
BAD_ROLLBACK_TOKEN_BODY: Final = {"error": "invalid_rollback_token"}

router = APIRouter()


def _forbidden(request: Request, reason: str, kid: str | None) -> JSONResponse:
    request.app.state.machine.sampler.record_failure(INTAKE_ROUTE, reason, peer(request), kid)
    return error_response(403, FORBIDDEN)


@router.post(intake_mac.INTAKE_PATH)
async def intake_wazuh(request: Request) -> JSONResponse:
    """5.4.2 steps 1 to 8."""
    ctx = request.app.state.machine
    headers = request.headers

    # 1. Headers present and non-empty.
    kid = headers.get(HEADER_KEY_ID, "")
    timestamp = headers.get(HEADER_TIMESTAMP, "")
    signature = headers.get(HEADER_SIGNATURE, "")
    if not kid or not timestamp or not signature:
        ctx.sampler.record_failure(INTAKE_ROUTE, REASON_MISSING_HEADERS, peer(request), None)
        return error_response(401, UNAUTHORIZED)

    # 2. Size: declared length first, then a capped read.
    declared = content_length(request)
    if declared is not None and declared > INTAKE_BODY_LIMIT:
        return error_response(413, PAYLOAD_TOO_LARGE)
    body = await read_body_capped(request, INTAKE_BODY_LIMIT)
    if body is None:
        return error_response(413, PAYLOAD_TOO_LARGE)

    # 3. Key ID, skew and signature (one HMAC whatever the outcome).
    reason = intake_mac.verify(ctx.intake_ring, kid, timestamp, signature, body, ctx.clock())
    if reason is not None:
        return _forbidden(request, reason, kid if kid.isascii() else None)
    binding = ctx.bindings.get(kid)
    if binding is None:  # every ring kid is bound at startup; this cannot pass silently
        return _forbidden(request, intake_mac.REASON_UNKNOWN_KID, kid)

    # 4. Body.
    try:
        parsed = intake.parse_body(body)
    except intake.InvalidBody:
        return invalid_request(["body"])

    # 5. Key binding.
    if intake.manager_mismatch(parsed, binding.manager):
        return _forbidden(request, REASON_MANAGER_BINDING, kid)
    ctx.sampler.record_kid_used(INTAKE_CHANNEL, kid)

    # 6. Schema.
    try:
        alert, srcip = intake.validate(parsed)
    except intake.InvalidFields as exc:
        logs.log_event(log, "intake_invalid", logging.INFO, fields=",".join(exc.fields))
        return invalid_request(exc.fields)

    # 7. Threshold: no rows at all [REQ-INTAKE-004].
    if alert.rule.level < ctx.settings.intake_min_level:
        return JSONResponse(status_code=200, content={"ignored": "below_threshold"})

    # 8. Transaction.
    req = intake.IntakeRequest.build(binding, alert, srcip, parsed, body)
    try:
        result = await intake.ingest(ctx.pool, req, test_mode=ctx.settings.test_mode,
                                     proposal_hook=ctx.proposal_hook, settings=ctx.settings)
    except LedgerAppendError as exc:
        logs.log_event(log, "ledger_append_failed", logging.ERROR,
                       sqlstate=exc.sqlstate or "", context="intake")
        await _signal_append_failure(ctx.pool, exc.sqlstate, "intake")
        return internal_error(request)
    except Exception as exc:  # 5.4.2 step 8: any exception → 500, rolled back
        logs.log_event(log, "internal_error", logging.ERROR, path=intake_mac.INTAKE_PATH,
                       error=type(exc).__name__, sqlstate=getattr(exc, "sqlstate", None) or "")
        return internal_error(request)
    return JSONResponse(status_code=200 if result.duplicate else 202, content=result.body())


async def _signal_append_failure(pool, sqlstate: str | None, context: str) -> None:
    """``NOTIFY reflex_integrity`` so the worker runs the 12.5 steps (12.5.1 step 2, WP-10)."""
    try:
        async with pool.connection() as conn:  # committed on exit: the NOTIFY is delivered
            await notify_append_failure_async(conn, sqlstate, context)
    except (psycopg.Error, OSError) as exc:
        logs.log_event(log, "integrity_signal_failed", logging.ERROR,
                       error=type(exc).__name__)


# --------------------------------------------------------------------------
# Engine endpoints (5.5.5, 5.6, 5.7) [REQ-DSP-007, REQ-CB-001..004, REQ-CISO-030]
# --------------------------------------------------------------------------
def _unauthorized() -> JSONResponse:
    return error_response(401, UNAUTHORIZED, {"WWW-Authenticate": "Bearer"})


async def _engine_token(request: Request, audience: str, route: str
                        ) -> jwt_profile.VerifiedToken | JSONResponse:
    """5.5.5 check 1, the 16 KiB cap, then checks 2 to 6; a response on any failure."""
    ctx = request.app.state.machine
    authorization = request.headers.get("authorization")
    try:
        jwt_profile.bearer_token(authorization)
    except jwt_profile.EngineTokenError as exc:
        ctx.sampler.record_failure(route, exc.reason, peer(request), None)
        return _unauthorized()
    declared = content_length(request)
    if declared is not None and declared > ENGINE_BODY_LIMIT:
        return error_response(413, PAYLOAD_TOO_LARGE)
    if await read_body_capped(request, ENGINE_BODY_LIMIT) is None:  # read and discarded
        return error_response(413, PAYLOAD_TOO_LARGE)
    try:
        verified = jwt_profile.verify_engine_token(authorization, audience, ctx.engine_ring)
    except jwt_profile.EngineTokenError as exc:
        ctx.sampler.record_failure(route, exc.reason, peer(request), exc.kid)
        return _unauthorized() if exc.status == 401 else error_response(403, FORBIDDEN)
    ctx.sampler.record_kid_used(ENGINE_CHANNEL, verified.kid)
    return verified


async def _engine_failure(request: Request, exc: Exception, context: str) -> JSONResponse:
    """500 for a failed engine transaction; a ledger append failure also signals 12.5.1."""
    ctx = request.app.state.machine
    if isinstance(exc, LedgerAppendError):
        logs.log_event(log, "ledger_append_failed", logging.ERROR,
                       sqlstate=exc.sqlstate or "", context=context)
        await _signal_append_failure(ctx.pool, exc.sqlstate, context)
    else:
        logs.log_event(log, "internal_error", logging.ERROR, path=request.url.path,
                       error=type(exc).__name__, sqlstate=getattr(exc, "sqlstate", None) or "")
    return internal_error(request)


@router.post(CLAIM_PATH)
async def engine_claim(request: Request) -> JSONResponse:
    """5.6: 200 ``{"status":"claimed"}`` or 409 ``{"error":"claim_refused"}``."""
    ctx = request.app.state.machine
    verified = await _engine_token(request, jwt_profile.AUD_CLAIM, CLAIM_ROUTE)
    if isinstance(verified, JSONResponse):
        return verified
    try:
        req = claim.parse_claims(verified.claims)
    except claim.InvalidClaim:  # the claim endpoint has no 422 (A-13)
        ctx.sampler.record_failure(CLAIM_ROUTE, REASON_CLAIM_CONTENT, peer(request),
                                   verified.kid)
        return error_response(403, FORBIDDEN)
    try:
        outcome = await claim.claim(ctx.pool, req, verified.kid, ring=ctx.rollback_ring,
                                    settings=ctx.settings)
    except claim.RefusalNotRecorded as exc:  # 12.5.1: refused, but the ledger is failing
        logs.log_event(log, "ledger_append_failed", logging.ERROR,
                       sqlstate=exc.sqlstate or "", context="claim_refused")
        logs.log_event(log, "claim_refused", logging.WARNING, run_id=exc.run_id or "",
                       reason=exc.reason)
        await _signal_append_failure(ctx.pool, exc.sqlstate, "claim_refused")
        return error_response(409, CLAIM_REFUSED)
    except Exception as exc:  # any failure rolls the transaction back: 500
        return await _engine_failure(request, exc, "claim")
    if outcome.accepted:
        return JSONResponse(status_code=200, content={"status": "claimed"})
    return error_response(409, CLAIM_REFUSED)


@router.post(CALLBACK_PATH)
async def engine_callback(request: Request) -> JSONResponse:
    """5.7: 200 ``{"status":"recorded","applied":true|false}``, 409, or 422."""
    ctx = request.app.state.machine
    verified = await _engine_token(request, jwt_profile.AUD_CALLBACK, CALLBACK_ROUTE)
    if isinstance(verified, JSONResponse):
        return verified
    try:
        req = callback.parse_claims(verified.claims)
    except callback.InvalidCallback as exc:  # valid credential, malformed content (A-13)
        logs.log_event(log, "callback_invalid", logging.INFO, fields=",".join(exc.fields))
        return invalid_request(exc.fields)
    try:
        outcome = await callback.record(ctx.pool, req, verified.kid, ring=ctx.rollback_ring,
                                        chat_id=ctx.settings.approval_chat_id,
                                        test_mode=ctx.settings.test_mode)
    except Exception as exc:  # any failure rolls the transaction back: 500
        return await _engine_failure(request, exc, "callback")
    if outcome.recorded:
        return JSONResponse(status_code=200,
                            content={"status": "recorded", "applied": outcome.applied})
    if outcome.token_mismatch:
        return error_response(422, BAD_ROLLBACK_TOKEN_BODY)
    return error_response(409, CALLBACK_REFUSED)
