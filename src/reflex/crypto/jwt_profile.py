"""Reflex verification profile for engine tokens (claim and callback) (spec 5.5.3, 5.5.5,
5.3.2) [REQ-CISO-030, REQ-SEC-003, REQ-SEC-004, REQ-SEC-015].

:func:`verify_engine_token` runs the six 5.5.5 checks in order; the first
failure ends verification:

1. ``Authorization`` matches ``^Bearer (<b64url>.<b64url>.<b64url>*)$``, else 401
   (``missing``);
2. the token is at most 4,096 bytes, else 403 (``too_long``);
3. the unverified header holds only ``alg``, ``typ`` and ``kid``; ``alg`` is exactly
   ``HS256``; ``typ`` is absent or ``JWT``; a ``kid``, if present, is a string listed
   in the engine ring (so ``jku``, ``x5u``, ``jwk``, ``x5c`` and ``crit`` are refused),
   else 403 (``bad_header``);
4. ``jwt.decode`` with ``algorithms=["HS256"]``, the route audience, issuer
   ``n8n-reflex``, 30 s leeway and ``exp``, ``iat``, ``nbf``, ``iss``, ``aud``, ``jti``
   required succeeds for the ``kid`` entry, or, with no ``kid``, for any ring entry
   tried active first (5.3.2, P-05.1), else 403 (``bad_signature``, ``expired``,
   ``not_yet_valid``, ``bad_aud``, ``bad_iss``, ``missing_claim``). ``aud`` must be the
   audience string itself (``strict_aud``), never a list that contains it;
5. ``exp − iat ≤ 300`` with both integers, else 403 (``lifetime``);
6. ``jti`` is ``"claim:" + dispatch_jti`` (claim) or ``"cb:"`` followed by
   ``^[A-Za-z0-9_-]{22,64}$`` (callback), else 403 (``bad_jti``).

A token signed with the dispatch key, the intake key, the rollback key or any
retired key fails check 4 `[REQ-SEC-004, REQ-SEC-015]`. The caller logs failures
through the auth-failure sampler (5.1); nothing here logs, ledgers or keeps a
token.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

import jwt

from reflex.constants import JWT_LEEWAY_S
from reflex.crypto.keyring import KeyRing

ISSUER: Final = "n8n-reflex"
AUD_CLAIM: Final = "reflex-engine-claim"
AUD_CALLBACK: Final = "reflex-engine-callback"
AUDIENCES: Final = (AUD_CLAIM, AUD_CALLBACK)
CLAIM_JTI_PREFIX: Final = "claim:"
CALLBACK_JTI_PREFIX: Final = "cb:"
MAX_TOKEN_BYTES: Final = 4096
MAX_LIFETIME_S: Final = 300
ALGORITHM: Final = "HS256"
ALLOWED_HEADER_KEYS: Final = frozenset({"alg", "typ", "kid"})
REQUIRED_CLAIMS: Final = ("exp", "iat", "nbf", "iss", "aud", "jti")

BEARER_RE: Final = re.compile(
    r"Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)")
DISPATCH_JTI_RE: Final = re.compile(r"[A-Za-z0-9_-]{22,64}")

# Failure reasons of the ``auth_failure`` log line (5.5.5).
REASON_MISSING: Final = "missing"
REASON_TOO_LONG: Final = "too_long"
REASON_BAD_HEADER: Final = "bad_header"
REASON_BAD_SIGNATURE: Final = "bad_signature"
REASON_EXPIRED: Final = "expired"
REASON_NOT_YET_VALID: Final = "not_yet_valid"
REASON_BAD_AUD: Final = "bad_aud"
REASON_BAD_ISS: Final = "bad_iss"
REASON_MISSING_CLAIM: Final = "missing_claim"
REASON_LIFETIME: Final = "lifetime"
REASON_BAD_JTI: Final = "bad_jti"
REASONS: Final = (
    REASON_MISSING, REASON_TOO_LONG, REASON_BAD_HEADER, REASON_BAD_SIGNATURE, REASON_EXPIRED,
    REASON_NOT_YET_VALID, REASON_BAD_AUD, REASON_BAD_ISS, REASON_MISSING_CLAIM,
    REASON_LIFETIME, REASON_BAD_JTI,
)


class EngineTokenError(Exception):
    """A failed check: ``status`` is 401 (check 1) or 403 (checks 2 to 6).

    ``kid`` is the presented header ``kid`` when it was a short ASCII string (for
    the log line), never key material.
    """

    def __init__(self, status: int, reason: str, kid: str | None = None) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.kid = kid


@dataclass(frozen=True)
class VerifiedToken:
    """A token that passed every check: its claims and the ring kid whose key verified it."""

    claims: Mapping[str, Any]
    kid: str


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _log_kid(value: Any) -> str | None:
    if isinstance(value, str) and value.isascii() and len(value) <= 16 and value.isprintable():
        return value
    return None


def bearer_token(authorization: str | None) -> str:
    """Check 1: the compact token from ``Authorization``; 401 ``missing`` otherwise."""
    if not isinstance(authorization, str):
        raise EngineTokenError(401, REASON_MISSING)
    match = BEARER_RE.fullmatch(authorization)
    if match is None:
        raise EngineTokenError(401, REASON_MISSING)
    return match.group(1)


def _check_header(token: str, ring: KeyRing) -> str | None:
    """Check 3: the header's ``kid`` (``None`` when absent); 403 ``bad_header`` otherwise."""
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError:
        raise EngineTokenError(403, REASON_BAD_HEADER) from None
    if not isinstance(header, dict):
        raise EngineTokenError(403, REASON_BAD_HEADER)
    kid = header.get("kid")
    log_kid = _log_kid(kid)
    if not set(header) <= ALLOWED_HEADER_KEYS:
        raise EngineTokenError(403, REASON_BAD_HEADER, log_kid)
    if header.get("alg") != ALGORITHM:
        raise EngineTokenError(403, REASON_BAD_HEADER, log_kid)
    if "typ" in header and header["typ"] != "JWT":
        raise EngineTokenError(403, REASON_BAD_HEADER, log_kid)
    if "kid" in header and (not isinstance(kid, str) or kid not in ring):
        raise EngineTokenError(403, REASON_BAD_HEADER, log_kid)
    return kid if "kid" in header else None


def _decode_reason(exc: jwt.InvalidTokenError) -> str:
    if isinstance(exc, jwt.ExpiredSignatureError):
        return REASON_EXPIRED
    if isinstance(exc, jwt.ImmatureSignatureError):
        return REASON_NOT_YET_VALID
    if isinstance(exc, jwt.InvalidAudienceError):
        return REASON_BAD_AUD
    if isinstance(exc, jwt.InvalidIssuerError):
        return REASON_BAD_ISS
    if isinstance(exc, jwt.exceptions.InvalidJTIError):
        return REASON_BAD_JTI
    if isinstance(exc, jwt.InvalidSignatureError):
        return REASON_BAD_SIGNATURE
    # Missing or malformed registered claims (an `iat` that is not a number, a payload
    # that is not a JSON object) after the signature verified.
    return REASON_MISSING_CLAIM


def _decode(token: str, audience: str, ring: KeyRing, kid: str | None
            ) -> tuple[dict[str, Any], str]:
    """Check 4: claims and the verifying kid; 403 with the first meaningful reason."""
    options = {"require": list(REQUIRED_CLAIMS), "strict_aud": True}
    for candidate_kid, key in ring.select(kid):
        try:
            claims = jwt.decode(token, key, algorithms=[ALGORITHM], audience=audience,
                                issuer=ISSUER, leeway=JWT_LEEWAY_S, options=options)
        except jwt.InvalidSignatureError:
            continue  # another ring entry may have signed it (no kid presented)
        except jwt.InvalidTokenError as exc:
            # The signature verified with this key: the claim failure is final.
            raise EngineTokenError(403, _decode_reason(exc), _log_kid(kid)) from None
        if not isinstance(claims, dict):
            raise EngineTokenError(403, REASON_MISSING_CLAIM, _log_kid(kid))
        return claims, candidate_kid
    raise EngineTokenError(403, REASON_BAD_SIGNATURE, _log_kid(kid))


def _check_jti(claims: Mapping[str, Any], audience: str, kid: str | None) -> None:
    """Check 6."""
    jti = claims.get("jti")
    if not isinstance(jti, str):
        raise EngineTokenError(403, REASON_BAD_JTI, kid)
    if audience == AUD_CLAIM:
        dispatch_jti = claims.get("dispatch_jti")
        if not isinstance(dispatch_jti, str) or jti != CLAIM_JTI_PREFIX + dispatch_jti:
            raise EngineTokenError(403, REASON_BAD_JTI, kid)
        return
    suffix = jti[len(CALLBACK_JTI_PREFIX):]
    if not jti.startswith(CALLBACK_JTI_PREFIX) or not DISPATCH_JTI_RE.fullmatch(suffix):
        raise EngineTokenError(403, REASON_BAD_JTI, kid)


def verify_engine_token(raw: str | None, audience: str, ring: KeyRing) -> VerifiedToken:
    """The 5.5.5 profile for ``Authorization: <raw>`` on the route with ``audience``.

    Raises :class:`EngineTokenError` (401 for check 1, 403 for checks 2 to 6).
    """
    if audience not in AUDIENCES:
        raise ValueError("audience must be the claim or the callback audience")
    token = bearer_token(raw)
    if len(token.encode("ascii")) > MAX_TOKEN_BYTES:
        raise EngineTokenError(403, REASON_TOO_LONG)
    kid = _check_header(token, ring)
    claims, used_kid = _decode(token, audience, ring, kid)
    iat, exp = claims.get("iat"), claims.get("exp")
    if not _is_int(iat) or not _is_int(exp) or not _is_int(claims.get("nbf")):
        raise EngineTokenError(403, REASON_MISSING_CLAIM, used_kid)
    if exp - iat > MAX_LIFETIME_S:
        raise EngineTokenError(403, REASON_LIFETIME, used_kid)
    _check_jti(claims, audience, used_kid)
    return VerifiedToken(claims=claims, kid=used_kid)
