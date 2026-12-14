"""SCRAM-SHA-256 verifiers (reflex.crypto.scram; spec 3.1, A-05)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

import psycopg
import pytest

from reflex.crypto import scram

# RFC 7677 section 3 example exchange: user "user", password "pencil".
RFC7677_PASSWORD = "pencil"
RFC7677_SALT_B64 = "W22ZaJ0SNY7soEsUEjb6gQ=="
RFC7677_AUTH_MESSAGE = (
    b"n=user,r=rOprNGfwEbeRWgbNEkqO,"
    b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,"
    b"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
)
RFC7677_CLIENT_PROOF_B64 = "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
RFC7677_SERVER_SIGNATURE_B64 = "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="


def test_rfc7677_vector():
    text = scram.verifier(RFC7677_PASSWORD, salt=base64.b64decode(RFC7677_SALT_B64))
    iterations, salt, stored_key, server_key = scram.parse_verifier(text)
    assert iterations == 4096
    assert base64.b64encode(salt).decode() == RFC7677_SALT_B64
    # ServerSignature = HMAC(ServerKey, AuthMessage)
    server_sig = hmac.new(server_key, RFC7677_AUTH_MESSAGE, hashlib.sha256).digest()
    assert base64.b64encode(server_sig).decode() == RFC7677_SERVER_SIGNATURE_B64
    # ClientKey = ClientProof XOR HMAC(StoredKey, AuthMessage); StoredKey = H(ClientKey)
    client_sig = hmac.new(stored_key, RFC7677_AUTH_MESSAGE, hashlib.sha256).digest()
    proof = base64.b64decode(RFC7677_CLIENT_PROOF_B64)
    client_key = bytes(a ^ b for a, b in zip(proof, client_sig, strict=True))
    assert hashlib.sha256(client_key).digest() == stored_key


def test_format_and_random_salt():
    a = scram.verifier("same-password-value")
    b = scram.verifier("same-password-value")
    assert a != b  # fresh 16-byte salt each time
    assert scram.VERIFIER_RE.fullmatch(a)
    assert len(scram.parse_verifier(a)[1]) == scram.SALT_BYTES
    assert scram.matches("same-password-value", a)
    assert not scram.matches("other-password-value", a)


@pytest.mark.parametrize(
    "bad",
    ["", "md5" + "0" * 32, "SCRAM-SHA-256$4096:c2FsdA==$AAAA:AAAA", "SCRAM-SHA-256$0:a$b:c",
     "SCRAM-SHA-256$4096:!!$" + "A" * 44 + ":" + "A" * 44],
)
def test_parse_rejects_non_verifiers(bad):
    with pytest.raises(scram.ScramError):
        scram.parse_verifier(bad)


def test_rejects_empty_and_oversized_passwords():
    with pytest.raises(scram.ScramError):
        scram.verifier("")
    with pytest.raises(scram.ScramError):
        scram.verifier("x" * (scram.MAX_PASSWORD_BYTES + 1))


def test_saslprep_rules():
    assert scram.saslprep("plain ASCII") == b"plain ASCII"
    assert scram.saslprep("I­X") == b"IX"  # soft hyphen maps to nothing (B.1)
    assert scram.saslprep("a b") == b"a b"  # non-ASCII space maps to SPACE (C.1.2)
    assert scram.saslprep("Ⅸ") == b"IX"  # NFKC
    assert scram.saslprep("a\x07b") == b"a\x07b"  # prohibited: raw bytes, as PostgreSQL does


@pytest.mark.parametrize("password", ["Ascii-Password_0123456789", "pässwörd-ÜnI cöde"])
def test_postgres_accepts_the_verifier(pg, password):
    """A role whose password was set from our verifier logs in with the plaintext."""
    role = f"scram_{secrets.token_hex(4)}"
    with psycopg.connect(pg.conninfo(), autocommit=True) as conn:
        conn.execute(
            psycopg.sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                psycopg.sql.Identifier(role), psycopg.sql.Literal(scram.verifier(password))
            )
        )
        stored = conn.execute(
            "SELECT rolpassword FROM pg_authid WHERE rolname = %s", (role,)
        ).fetchone()[0]
    assert stored.startswith("SCRAM-SHA-256$4096:")
    with psycopg.connect(pg.conninfo(user=role, password=password)) as conn:
        assert conn.execute("SELECT current_user").fetchone() == (role,)
    with pytest.raises(psycopg.OperationalError):
        psycopg.connect(pg.conninfo(user=role, password=password + "x"))
