"""AT-012: the ledger is append-only for every role (spec 3.3, 3.4) [REQ-LED-002, REQ-DATA-006].

UPDATE, DELETE and TRUNCATE fail as ``reflex_app`` (no privilege), as
``reflex_owner`` and as the superuser (the ``reject_mutation`` triggers);
``\\dp ledger`` shows ``ar`` only for the app role; no runtime service loads
the owner or superuser password.
"""

from __future__ import annotations

import dataclasses

import psycopg
import pytest

from conftest import GENESIS_HASH, LEDGER_INSERT_SQL, build_ledger_row
from reflex import config

pytestmark = pytest.mark.at("AT-012")

MUTATIONS = (
    "UPDATE reflex.ledger SET actor_id = 'tampered'",
    "DELETE FROM reflex.ledger",
    "TRUNCATE reflex.ledger",
    "DELETE FROM reflex.ledger_head",
    "TRUNCATE reflex.ledger_head",
)


@pytest.fixture
def chained(db):
    """Two valid entries appended as reflex_app."""
    first = build_ledger_row(1, GENESIS_HASH)
    second = build_ledger_row(2, first.hash)
    with db.connect("app", autocommit=False) as conn:
        conn.execute(LEDGER_INSERT_SQL, first.params())
        conn.execute(LEDGER_INSERT_SQL, second.params())
        conn.commit()
    return db, (first, second)


def _ledger_state(db) -> tuple:
    with db.connect("super") as conn:
        rows = conn.execute(
            "SELECT seq, actor_id, hash FROM reflex.ledger ORDER BY seq"
        ).fetchall()
        head = conn.execute("SELECT seq, hash FROM reflex.ledger_head").fetchall()
    return rows, head


@pytest.mark.parametrize("statement", MUTATIONS)
def test_app_role_cannot_mutate(chained, statement):
    db, _ = chained
    before = _ledger_state(db)
    with db.connect("app") as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(statement)
    assert _ledger_state(db) == before


@pytest.mark.parametrize("role", ["owner", "super"])
@pytest.mark.parametrize("statement", MUTATIONS)
def test_owner_and_superuser_cannot_mutate(chained, role, statement):
    db, _ = chained
    before = _ledger_state(db)
    with db.connect(role) as conn, pytest.raises(
        psycopg.errors.RaiseException, match="is not allowed"
    ):
        conn.execute(statement)
    assert _ledger_state(db) == before


def test_dp_ledger_shows_ar_for_the_app_role_only(db):
    with db.connect("super") as conn:
        ledger_acl, head_acl = (
            conn.execute(
                "SELECT relacl::text[] FROM pg_class WHERE oid = %s::regclass", (rel,)
            ).fetchone()[0]
            for rel in ("reflex.ledger", "reflex.ledger_head")
        )
    assert "reflex_app=ar/reflex_owner" in ledger_acl
    assert "reflex_app=r/reflex_owner" in head_acl
    known = ("reflex_owner=", "reflex_app=")
    others = [a for a in ledger_acl + head_acl if not a.startswith(known)]
    assert others == []  # no PUBLIC or other grantee


def test_inserts_still_work_for_the_app_role(chained):
    db, (_, second) = chained
    third = build_ledger_row(3, second.hash)
    with db.connect("app") as conn:
        conn.execute(LEDGER_INSERT_SQL, third.params())
    rows, head = _ledger_state(db)
    assert [r[0] for r in rows] == [1, 2, 3]
    assert head == [(3, third.hash)]


def test_runtime_services_load_no_owner_or_superuser_password():
    """Only the migrate loader reads the owner and superuser password files (spec 1.3, 11.2)."""
    runtime = (config.MachineSecrets, config.OperatorSecrets, config.WorkerSecrets,
               config.BackupSecrets)
    for cls in runtime:
        names = {f.name for f in dataclasses.fields(cls)}
        assert "db_owner_password" not in names and "db_superuser_password" not in names, cls
        assert "db_app_password" in names, cls
    migrate = {f.name for f in dataclasses.fields(config.MigrateSecrets)}
    assert migrate == {"db_superuser_password", "db_owner_password", "db_app_scram_verifier"}
    assert "db_app_password" not in migrate  # migrate gets only the verifier (A-05)
