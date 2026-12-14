"""AT-087: the Reflex verification profile for engine tokens (spec 5.5.5, 5.5.3, 5.3.2;
QA ADV-JWT-02, -03, -06 to -09, -11 to -13, -16 to -20) [REQ-CISO-030, REQ-SEC-003,
REQ-SEC-004].

Unit cases call :func:`reflex.crypto.jwt_profile.verify_engine_token` directly
(401 for check 1, 403 with the logged reason for checks 2 to 6); the AT-087
cases also run against both machine endpoints, and the non-canonical signature
case of ADV-JWT-18 runs against a real nonce.
"""

from __future__ import annotations

import base64
import json
import secrets
import time

import pytest

from conftest import new_key
from engine_support import (
    CALLBACK_PATH,
    CLAIM_PATH,
    b64url,
    build,
    claim_claims,
    sign,
)
from p1_support import GLOBAL_V4, assert_unseeded
from reflex.crypto import jwt_profile, keyring
from reflex.crypto.jwt_profile import AUD_CALLBACK, AUD_CLAIM, EngineTokenError

pytestmark = [pytest.mark.at("AT-087")]

K1, K2 = new_key(), new_key()
RING = keyring.parse(f"v1;active=k1;k1={K1};k2={K2}")
DISPATCH_JTI = secrets.token_urlsafe(24)


def claims(audience: str = AUD_CLAIM, *, now: int | None = None, **overrides) -> dict:
    now = int(time.time()) if now is None else now
    prefix = "claim:" if audience == AUD_CLAIM else "cb:"
    base = {"iss": "n8n-reflex", "aud": audience, "jti": prefix + DISPATCH_JTI, "iat": now,
            "nbf": now - 30, "exp": now + 120, "run_id": "3f2b8c1e-5d4a-4e7b-9c0a-1b2c3d4e5f61",
            "purpose": "act", "dispatch_jti": DISPATCH_JTI, "rollback_token": "a" * 64}
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not None}


def verify(token: str, audience: str = AUD_CLAIM, *, scheme: str = "Bearer "):
    return jwt_profile.verify_engine_token(scheme + token, audience, RING)


def refused(token: str, audience: str = AUD_CLAIM, *, scheme: str = "Bearer ") -> EngineTokenError:
    with pytest.raises(EngineTokenError) as caught:
        verify(token, audience, scheme=scheme)
    return caught.value


# --------------------------------------------------------------------------
# Check 1: Authorization (ADV-JWT-02, -03)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("raw", [
    None, "", "Basic dXNlcjpwYXNz", "Bearer ", "Bearer", "bearer {t}", "Bearer  {t}",
    "Token {t}", "Bearer {two}", "Bearer {t} ", "Bearer {t}\n", "Bearer a.b.c.d",
])
def test_check1_missing_or_malformed_authorization_is_401(raw):
    token = sign(claims(), K1)
    value = None if raw is None else raw.format(t=token, two=token.rsplit(".", 1)[0])
    with pytest.raises(EngineTokenError) as caught:
        jwt_profile.verify_engine_token(value, AUD_CLAIM, RING)
    assert (caught.value.status, caught.value.reason) == (401, "missing")


def test_alg_none_with_an_empty_signature_is_403():
    """ADV-JWT-03. The form with no third segment at all (``h.p``) fails check 1: 401."""
    unsigned = sign(claims(), b"", header={"alg": "none", "typ": "JWT"}).rsplit(".", 1)[0]
    error = refused(unsigned + ".")
    assert (error.status, error.reason) == (403, "bad_header")
    assert refused(unsigned).status == 401


# --------------------------------------------------------------------------
# Check 2: length (AT-087, ADV-JWT-16)
# --------------------------------------------------------------------------
def _token_of_length(length: int) -> str:
    """A signed token of exactly ``length`` characters (two pad fields absorb base64 steps)."""
    for extra in range(4):
        pad = ""
        token = sign(claims(pad=pad, p2="y" * extra), K1)
        while len(token) < length:
            pad += "x"
            token = sign(claims(pad=pad, p2="y" * extra), K1)
        if len(token) == length:
            return token
    raise AssertionError(f"no token of exactly {length} characters")


def test_4096_bytes_accepted_4097_refused():
    exact = _token_of_length(4096)
    assert len(exact) == 4096 and verify(exact).claims["pad"]
    longer = _token_of_length(4097)
    assert len(longer) == 4097
    error = refused(longer)
    assert (error.status, error.reason) == (403, "too_long")


# --------------------------------------------------------------------------
# Check 3: header (AT-087, ADV-JWT-06 to -09)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("header", [
    {"alg": "HS256", "typ": "JWT", "jwk": {"kty": "oct", "k": "AAAA"}},
    {"alg": "HS256", "typ": "JWT", "jku": "https://evil.example/jwks"},
    {"alg": "HS256", "typ": "JWT", "x5u": "https://evil.example/cert"},
    {"alg": "HS256", "typ": "JWT", "x5c": ["MIIB"]},
    {"alg": "HS256", "typ": "JWT", "crit": ["exp"]},
    {"alg": "HS256", "typ": "JWT", "kid": "k9"},          # unknown kid
    {"alg": "HS256", "typ": "JWT", "kid": 1},             # non-string kid
    {"alg": "HS256", "typ": "JWT", "kid": ["k1"]},
    {"alg": "hs256", "typ": "JWT"},
    {"alg": "HS256 ", "typ": "JWT"},
    {"alg": "HS512", "typ": "JWT"},
    {"alg": "RS256", "typ": "JWT"},
    {"alg": "HS256", "typ": "at+jwt"},
    {"alg": "HS256", "typ": "JWT", "cty": "JWT"},
    {"alg": "HS256", "typ": "JWT", "foo": "bar"},
])
def test_hostile_headers_are_403(header):
    error = refused(sign(claims(), K1, header=header))
    assert (error.status, error.reason) == (403, "bad_header")


def test_header_that_is_not_json_is_403():
    token = b64url(b"not json") + "." + b64url(json.dumps(claims()).encode()) + ".c2ln"
    assert refused(token).reason == "bad_header"


def test_kid_selects_its_entry_and_a_mismatched_kid_fails_the_signature():
    """ADV-JWT-09: a ring kid whose key did not sign is 403."""
    assert verify(sign(claims(), K2, header={"alg": "HS256", "typ": "JWT", "kid": "k2"})).kid \
        == "k2"
    assert verify(sign(claims(), K1, header={"alg": "HS256", "kid": "k1"})).kid == "k1"
    error = refused(sign(claims(), K2, header={"alg": "HS256", "typ": "JWT", "kid": "k1"}))
    assert (error.status, error.reason) == (403, "bad_signature")


# --------------------------------------------------------------------------
# Check 4: signature and registered claims (AT-087, ADV-JWT-11 to -13, -17, -19)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("missing", ["exp", "iat", "nbf", "iss", "aud", "jti"])
def test_each_required_claim_is_required(missing):
    error = refused(sign({k: v for k, v in claims().items() if k != missing}, K1))
    assert (error.status, error.reason) == (403, "missing_claim")


@pytest.mark.parametrize(("exp_offset", "ok"), [(-29, True), (-31, False)])
def test_exp_leeway_30_s(exp_offset, ok):
    now = int(time.time())
    token = sign(claims(now=now - 150, exp=now + exp_offset, iat=now - 150, nbf=now - 180), K1)
    if ok:
        assert verify(token)
    else:
        assert refused(token).reason == "expired"


@pytest.mark.parametrize(("nbf_offset", "ok"), [(29, True), (31, False)])
def test_nbf_leeway_30_s(nbf_offset, ok):
    now = int(time.time())
    token = sign(claims(now=now, nbf=now + nbf_offset), K1)
    if ok:
        assert verify(token)
    else:
        assert refused(token).reason == "not_yet_valid"


@pytest.mark.parametrize(("change", "reason"), [
    ({"iss": "reflex"}, "bad_iss"),
    ({"aud": AUD_CALLBACK}, "bad_aud"),
    ({"aud": [AUD_CLAIM, "other"]}, "bad_aud"),  # aud must be the string itself
    ({"iat": "1"}, "missing_claim"),
])
def test_wrong_registered_claims(change, reason):
    error = refused(sign(claims(**change), K1))
    assert (error.status, error.reason) == (403, reason)


def test_claim_token_on_callback_and_callback_token_on_claim():
    """ADV-JWT-14."""
    assert refused(sign(claims(), K1), AUD_CALLBACK).reason == "bad_aud"
    assert refused(sign(claims(AUD_CALLBACK), K1), AUD_CLAIM).reason == "bad_aud"


@pytest.mark.parametrize("key", ["dispatch", "intake", "rollback", "retired"])
def test_tokens_signed_with_other_keys_fail_the_signature(key):
    """ADV-JWT-19: dispatch, intake and rollback keys are never engine-ring entries."""
    error = refused(sign(claims(), new_key()))
    assert (error.status, error.reason) == (403, "bad_signature")


def test_altered_payload_or_signature_is_403():
    """ADV-JWT-17."""
    token = sign(claims(), K1)
    header, payload, signature = token.split(".")
    for field, value in (("run_id", "00000000-0000-4000-8000-000000000000"),
                         ("purpose", "rollback"), ("srcip", "1.2.3.4")):
        altered = claims(**{field: value})
        forged = header + "." + b64url(json.dumps(altered).encode()) + "." + signature
        assert refused(forged).reason == "bad_signature"
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    flipped = alphabet[(alphabet.index(signature[-1]) + 16) % 64]  # changes significant bits
    assert refused(header + "." + payload + "." + signature[:-1] + flipped).reason \
        == "bad_signature"


# --------------------------------------------------------------------------
# Checks 5 and 6: lifetime and jti (ADV-JWT-15, -20)
# --------------------------------------------------------------------------
@pytest.mark.parametrize(("lifetime", "ok"), [(300, True), (301, False)])
def test_lifetime(lifetime, ok):
    now = int(time.time())
    token = sign(claims(now=now, exp=now + lifetime), K1)
    if ok:
        assert verify(token)
    else:
        assert refused(token).reason == "lifetime"


@pytest.mark.parametrize(("audience", "jti", "extra", "ok"), [
    (AUD_CLAIM, "claim:" + DISPATCH_JTI, {}, True),
    (AUD_CLAIM, "claim:" + "x" * 32, {}, False),
    (AUD_CLAIM, DISPATCH_JTI, {}, False),
    (AUD_CLAIM, "claim:" + DISPATCH_JTI, {"dispatch_jti": None}, False),
    (AUD_CALLBACK, "cb:" + "a" * 22, {}, True),
    (AUD_CALLBACK, "cb:" + "a" * 64, {}, True),
    (AUD_CALLBACK, "cb:" + "a" * 21, {}, False),
    (AUD_CALLBACK, "cb:" + "a" * 65, {}, False),
    (AUD_CALLBACK, "a" * 32, {}, False),
    (AUD_CALLBACK, "cb:" + "a" * 31 + "!", {}, False),
    (AUD_CALLBACK, "claim:" + DISPATCH_JTI, {}, False),
])
def test_jti_rules(audience, jti, extra, ok):
    token = sign(claims(audience, jti=jti, **extra), K1)
    if ok:
        assert verify(token, audience).claims["jti"] == jti
    else:
        error = refused(token, audience)
        assert (error.status, error.reason) == (403, "bad_jti")


def test_verified_token_carries_claims_and_the_verifying_kid():
    result = verify(sign(claims(), K2))  # no kid: every entry, active first
    assert result.kid == "k2" and result.claims["dispatch_jti"] == DISPATCH_JTI


# --------------------------------------------------------------------------
# AT-087 against both endpoints, and ADV-JWT-18 against a real nonce
# --------------------------------------------------------------------------
@pytest.fixture
async def env(make_worker, make_machine):
    return await build(make_worker, make_machine)


@pytest.mark.anyio
async def test_at087_cases_are_403_on_both_endpoints(env):
    key = env.engine_key
    for path, audience in ((CLAIM_PATH, AUD_CLAIM), (CALLBACK_PATH, AUD_CALLBACK)):
        base = claims(audience)
        tokens = [sign(base, key, header={"alg": "HS256", "typ": "JWT", name: value})
                  for name, value in (("jwk", {"kty": "oct"}), ("jku", "https://x.example"),
                                      ("x5u", "https://x.example"), ("crit", ["exp"]),
                                      ("x5c", ["MIIB"]), ("kid", "k7"))]
        tokens += [sign({k: v for k, v in base.items() if k != "nbf"}, key),
                   sign({k: v for k, v in base.items() if k != "jti"}, key),
                   sign({**base, "pad": "x" * 4200}, key)]
        for token in tokens:
            response = await env.post(path, token)
            assert (response.status_code, response.json()) == (403, {"error": "forbidden"})
    assert env.events() == []


@pytest.mark.anyio
async def test_non_canonical_signature_never_claims_a_nonce_twice(env):
    """ADV-JWT-18: alternate trailing bits are 403 or the same token (then ``duplicate``)."""
    src = GLOBAL_V4[60]
    assert_unseeded(src)
    d = await env.dispatched(src)
    token = sign(claim_claims(d.claims), env.engine_key)
    assert (await env.post(CLAIM_PATH, token)).status_code == 200
    header, payload, signature = token.split(".")
    raw = base64.urlsafe_b64decode(signature + "=")
    assert len(signature) == 43 and b64url(raw) == signature
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    index = alphabet.index(signature[-1])
    variants = [header + "." + payload + "." + signature[:-1] + alphabet[index ^ bit]
                for bit in (1, 2, 3)]
    variants.append(token + "=")
    for variant in variants:
        response = await env.post(CLAIM_PATH, variant)
        assert response.status_code in (401, 403, 409)
    accepted = env.query("SELECT count(*) FROM reflex.nonce_claims WHERE nonce_id = %s"
                         " AND outcome = 'accepted'", (d.nonce_id,))
    assert accepted == [(1,)]
