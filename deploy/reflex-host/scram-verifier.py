#!/usr/bin/env python3
"""Print the PostgreSQL SCRAM-SHA-256 verifier of a password read on stdin (spec 3.1, 11.3).

[REQ-SEC-008, REQ-DATA-006, A-05]

Installed as ``/opt/reflex/bin/scram-verifier.py`` (``root:root 0750``) and run
by ``render-secrets.sh runtime`` as::

    python3 -I /opt/reflex/bin/scram-verifier.py < "$WORK/REFLEX_DB_PASSWORD" > "$WORK/verifier"

The verifier is rendered as ``migrate/db_app_scram_verifier``; ``reflex-migrate``
runs ``ALTER ROLE reflex_app PASSWORD '<verifier>'``, so ``migrate`` never holds
the app password and no plaintext password is ever part of SQL text.

The password is the stdin bytes with one trailing ``\\n`` or ``\\r\\n`` removed,
exactly as ``reflex.secretfiles.read_secret`` reads ``db_app_password`` in the
services. Output: one line ``SCRAM-SHA-256$4096:<salt>$<StoredKey>:<ServerKey>``
(RFC 5802, RFC 7677; 16-byte random salt, PostgreSQL's defaults). SASLprep
follows PostgreSQL's ``pg_saslprep``: a password that is not valid for SASLprep
is hashed as its raw UTF-8 bytes.

Standard library only (the Reflex host has no ``reflex`` package). This is the
same algorithm as ``reflex.crypto.scram``; ``tests/deploy/test_scram_verifier.py``
proves both produce verifiers PostgreSQL accepts for the same password.
Exit 0 on success, 1 on an unusable password (empty, multi-line, not UTF-8,
over 1024 bytes). Nothing about the password is ever printed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import stringprep
import sys
import unicodedata

SCRAM_ITERATIONS = 4096  # PostgreSQL's default scram_iterations
SALT_BYTES = 16  # PostgreSQL's SCRAM_DEFAULT_SALT_LEN
MAX_PASSWORD_BYTES = 1024
MAX_INPUT_BYTES = 64 * 1024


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
        or stringprep.in_table_a1(ch)
    )


def saslprep(password: str) -> bytes:
    """The bytes PostgreSQL hashes for ``password`` (``pg_saslprep`` semantics)."""
    raw = password.encode("utf-8")
    if password.isascii() and all(0x20 <= b < 0x7F for b in raw):
        return raw
    mapped = "".join(
        " " if stringprep.in_table_c12(ch) else ch
        for ch in password
        if not stringprep.in_table_b1(ch)
    )
    normalized = unicodedata.normalize("NFKC", mapped)
    if not normalized or any(_prohibited(ch) for ch in normalized):
        return raw
    if any(stringprep.in_table_d1(ch) for ch in normalized):
        if any(stringprep.in_table_d2(ch) for ch in normalized):
            return raw
        if not (stringprep.in_table_d1(normalized[0]) and stringprep.in_table_d1(normalized[-1])):
            return raw
    return normalized.encode("utf-8")


def verifier(password: str, salt: bytes, iterations: int = SCRAM_ITERATIONS) -> str:
    salted = hashlib.pbkdf2_hmac("sha256", saslprep(password), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    b64 = base64.b64encode
    return (
        f"SCRAM-SHA-256${iterations}:{b64(salt).decode()}"
        f"${b64(stored_key).decode()}:{b64(server_key).decode()}"
    )


def read_password(data: bytes) -> str:
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError("input too large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("password is not UTF-8") from None
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if "\n" in text or "\r" in text or "\x00" in text:
        raise ValueError("password must be a single line")
    if not text:
        raise ValueError("password is empty")
    if len(text.encode("utf-8")) > MAX_PASSWORD_BYTES:
        raise ValueError(f"password longer than {MAX_PASSWORD_BYTES} bytes")
    return text


def main() -> int:
    if len(sys.argv) != 1:
        print("usage: scram-verifier.py < password-file", file=sys.stderr)
        return 64
    try:
        password = read_password(sys.stdin.buffer.read(MAX_INPUT_BYTES + 1))
    except ValueError as exc:
        print(f"scram-verifier: {exc}", file=sys.stderr)
        return 1
    sys.stdout.write(verifier(password, secrets.token_bytes(SALT_BYTES)) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
