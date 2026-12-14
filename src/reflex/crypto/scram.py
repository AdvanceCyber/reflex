"""PostgreSQL SCRAM-SHA-256 password verifiers (RFC 5802, RFC 7677) [REQ-SEC-008, A-05].

``reflex-migrate`` sets the ``reflex_migrate`` and ``reflex_app`` login
passwords with ``ALTER ROLE … PASSWORD '<verifier>'`` so no plaintext
password ever appears in SQL text (spec 3.1). PostgreSQL stores a string of
the form below as-is::

    SCRAM-SHA-256$<iterations>:<salt b64>$<StoredKey b64>:<ServerKey b64>

The password is prepared with SASLprep (RFC 4013) exactly as PostgreSQL's
``pg_saslprep`` does: when the password is not valid for SASLprep (for example
it holds a prohibited character), the raw UTF-8 bytes are used instead.

Standard library only, so ``deploy/reflex-host/scram-verifier.py`` can share the logic.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import secrets
import stringprep
import unicodedata
from typing import Final

SCRAM_ITERATIONS: Final = 4096  # PostgreSQL's default scram_iterations
SALT_BYTES: Final = 16  # PostgreSQL's SCRAM_DEFAULT_SALT_LEN
MAX_PASSWORD_BYTES: Final = 1024

_B64: Final = r"[A-Za-z0-9+/]+={0,2}"
VERIFIER_RE: Final = re.compile(
    rf"SCRAM-SHA-256\$(?P<iter>[1-9][0-9]{{0,9}}):(?P<salt>{_B64})"
    rf"\$(?P<stored>{_B64}):(?P<server>{_B64})"
)


class ScramError(ValueError):
    """A password or verifier that cannot be used. Messages never hold the value."""


def _prohibited(ch: str) -> bool:
    return (
        stringprep.in_table_c12(ch)
        or stringprep.in_table_c21_c22(ch)
        or stringprep.in_table_c3(ch)
        or stringprep.in_table_c4(ch)
        or stringprep.in_table_c5(ch)
        or stringprep.in_table_c6(ch)
        or stringprep.in_table_c7(ch)
        or stringprep.in_table_c8(ch)
        or stringprep.in_table_c9(ch)
        or stringprep.in_table_a1(ch)  # unassigned code points (stored strings, RFC 4013 2.5)
    )


def saslprep(password: str) -> bytes:
    """Return the bytes PostgreSQL hashes for ``password`` (``pg_saslprep`` semantics)."""
    raw = password.encode("utf-8")
    if password.isascii() and all(0x20 <= b < 0x7F for b in raw):
        return raw  # printable ASCII is unchanged by SASLprep
    # 1. Map: non-ASCII spaces to SPACE, "commonly mapped to nothing" removed.
    mapped = "".join(
        " " if stringprep.in_table_c12(ch) else ch
        for ch in password
        if not stringprep.in_table_b1(ch)
    )
    # 2. Normalise with NFKC.
    normalized = unicodedata.normalize("NFKC", mapped)
    if not normalized:
        return raw
    # 3. Prohibited output: fall back to the raw bytes, as PostgreSQL does.
    if any(_prohibited(ch) for ch in normalized):
        return raw
    # 4. Bidirectional characters (RFC 3454 section 6).
    has_ral = any(stringprep.in_table_d1(ch) for ch in normalized)
    if has_ral:
        if any(stringprep.in_table_d2(ch) for ch in normalized):
            return raw
        if not (stringprep.in_table_d1(normalized[0]) and stringprep.in_table_d1(normalized[-1])):
            return raw
    return normalized.encode("utf-8")


def _keys(password: str, salt: bytes, iterations: int) -> tuple[bytes, bytes]:
    salted = hashlib.pbkdf2_hmac("sha256", saslprep(password), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    return stored_key, server_key


def verifier(
    password: str, *, salt: bytes | None = None, iterations: int = SCRAM_ITERATIONS
) -> str:
    """Compute the PostgreSQL SCRAM-SHA-256 verifier string for ``password``.

    ``salt`` defaults to 16 random bytes; pass one only for test vectors.
    """
    if not isinstance(password, str) or not password:
        raise ScramError("password must be a non-empty string")
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        raise ScramError(f"password longer than {MAX_PASSWORD_BYTES} bytes")
    if iterations < 1:
        raise ScramError("iterations must be positive")
    salt = secrets.token_bytes(SALT_BYTES) if salt is None else salt
    if not salt:
        raise ScramError("salt must not be empty")
    stored_key, server_key = _keys(password, salt, iterations)
    b64 = base64.b64encode
    return (
        f"SCRAM-SHA-256${iterations}:{b64(salt).decode()}"
        f"${b64(stored_key).decode()}:{b64(server_key).decode()}"
    )


def parse_verifier(text: str) -> tuple[int, bytes, bytes, bytes]:
    """Return ``(iterations, salt, stored_key, server_key)`` or raise :class:`ScramError`."""
    m = VERIFIER_RE.fullmatch(text)
    if m is None:
        raise ScramError("not a SCRAM-SHA-256 verifier")
    try:
        salt = base64.b64decode(m["salt"], validate=True)
        stored = base64.b64decode(m["stored"], validate=True)
        server = base64.b64decode(m["server"], validate=True)
    except (binascii.Error, ValueError):
        raise ScramError("SCRAM verifier has invalid base64") from None
    if not salt or len(stored) != 32 or len(server) != 32:
        raise ScramError("SCRAM verifier has wrong key or salt length")
    return int(m["iter"]), salt, stored, server


def matches(password: str, verifier_text: str) -> bool:
    """True if ``password`` produces ``verifier_text`` (constant-time key comparison)."""
    iterations, salt, stored, server = parse_verifier(verifier_text)
    s2, k2 = _keys(password, salt, iterations)
    return hmac.compare_digest(stored + server, s2 + k2)
