"""Roles, bootstrap and grants (spec 3.1, 3.4) [REQ-DATA-006, REQ-CISO-023, CISO N-03]."""

from __future__ import annotations

import secrets

import psycopg
import pytest

from reflex.crypto import scram

ALL_TABLES_SQL = (
    "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
    " WHERE n.nspname = 'reflex' AND c.relkind = 'r'"
)

# Spec 3.4, table by table: the privileges reflex_app holds.
EXPECTED_APP_PRIVILEGES = {
    "ledger": {"SELECT", "INSERT"},
    "ledger_head": {"SELECT"},
    "tenants": {"SELECT"},
    "playbooks": {"SELECT"},
    "playbook_versions": {"SELECT"},
    "alembic_version": {"SELECT"},
    **{t: {"SELECT", "INSERT"} for t in (
        "decisions", "nonces", "nonce_claims", "callback_receipts", "dispatch_attempts")},
    **{t: {"SELECT", "INSERT", "UPDATE"} for t in (
        "users", "approvers", "incidents", "alerts", "tenant_playbooks", "runs", "approvals",
        "telegram_messages", "settings")},
    "telegram_state": {"SELECT", "UPDATE"},
    **{t: {"SELECT", "INSERT", "UPDATE", "DELETE"} for t in (
        "user_roles", "allowlist_entries", "sessions", "enrichment_cache")},
}


def test_role_attributes(db):
    with db.connect("super") as conn:
        rows = {r[0]: r[1:] for r in conn.execute(
            "SELECT rolname, rolcanlogin, rolinherit, rolsuper, rolcreatedb, rolcreaterole,"
            " rolreplication, rolbypassrls, rolconnlimit FROM pg_roles"
            " WHERE rolname IN ('reflex_owner', 'reflex_migrate', 'reflex_app')"
        )}
        members = conn.execute(
            "SELECT r.rolname, m.rolname, am.inherit_option, am.set_option"
            " FROM pg_auth_members am JOIN pg_roles r ON r.oid = am.roleid"
            " JOIN pg_roles m ON m.oid = am.member"
            " WHERE r.rolname LIKE 'reflex_%' OR m.rolname LIKE 'reflex_%'"
        ).fetchall()
        configs = dict(conn.execute(
            "SELECT r.rolname, s.setconfig FROM pg_db_role_setting s"
            " JOIN pg_roles r ON r.oid = s.setrole WHERE s.setdatabase = 0"
        ).fetchall())
    assert rows["reflex_owner"] == (False, True, False, False, False, False, False, -1)
    assert rows["reflex_migrate"] == (True, False, False, False, False, False, False, -1)
    assert rows["reflex_app"] == (True, False, False, False, False, False, False, 40)
    # Only reflex_migrate is a member of reflex_owner, usable through SET ROLE only.
    assert members == [("reflex_owner", "reflex_migrate", False, True)]
    assert configs["reflex_app"] == ["search_path=reflex"]
    assert configs["reflex_migrate"] == ["search_path=reflex"]


def test_logins_use_the_scram_verifiers(db):
    with db.connect("super") as conn:
        stored = dict(conn.execute(
            "SELECT rolname, rolpassword FROM pg_authid"
            " WHERE rolname IN ('reflex_owner', 'reflex_migrate', 'reflex_app')"
        ).fetchall())
    assert stored["reflex_owner"] is None  # no login path at all
    assert stored["reflex_app"] == db.cluster.app_verifier  # stored as rendered
    assert scram.matches(db.cluster.owner_password, stored["reflex_migrate"])
    with db.connect("app") as conn:
        assert conn.execute("SELECT current_user, current_setting('search_path')").fetchone() == (
            "reflex_app", "reflex"
        )
    with pytest.raises(psycopg.OperationalError):
        psycopg.connect(db.cluster.server.conninfo(db.name, "reflex_app", "wrong-" + "x" * 20))
    with pytest.raises(psycopg.OperationalError):
        psycopg.connect(db.cluster.server.conninfo(db.name, "reflex_owner", "anything"))


def test_reflex_migrate_owns_nothing_until_set_role(db):
    with db.connect("migrate") as conn:
        assert conn.execute("SELECT current_user").fetchone() == ("reflex_migrate",)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT 1 FROM reflex.ledger LIMIT 1")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("CREATE TABLE reflex.x (id int)")
        conn.execute("SET ROLE reflex_owner")
        assert conn.execute("SELECT current_user").fetchone() == ("reflex_owner",)


def test_app_cannot_become_owner_or_create_objects(db):
    with db.connect("app") as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SET ROLE reflex_owner")
        for statement in (
            "CREATE TEMP TABLE shadow (id int)",           # TEMPORARY revoked (CISO N-03)
            "CREATE TABLE public.x (id int)",              # CREATE on public revoked
            "CREATE TABLE reflex.x (id int)",              # USAGE only on reflex
            "CREATE SCHEMA evil",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement)


def test_public_cannot_connect(db):
    name = f"stranger_{secrets.token_hex(4)}"
    password = secrets.token_urlsafe(24)
    with db.connect("super") as conn:
        conn.execute(
            psycopg.sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                psycopg.sql.Identifier(name), psycopg.sql.Literal(scram.verifier(password))
            )
        )
    with pytest.raises(psycopg.OperationalError, match="permission denied"):
        psycopg.connect(db.cluster.server.conninfo(db.name, name, password))


def test_app_grants_are_exactly_spec_3_4(db):
    with db.connect("super") as conn:
        tables = {r[0] for r in conn.execute(ALL_TABLES_SQL)}
        privs: dict[str, set[str]] = {t: set() for t in tables}
        for table, privilege in conn.execute(
            "SELECT table_name, privilege_type FROM information_schema.role_table_grants"
            " WHERE table_schema = 'reflex' AND grantee = 'reflex_app'"
        ):
            privs[table].add(privilege)
        sequences = conn.execute(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = 'reflex' AND c.relkind = 'S'"
        ).fetchone()[0]
        public = conn.execute(
            "SELECT count(*) FROM information_schema.role_table_grants"
            " WHERE table_schema = 'reflex' AND grantee = 'PUBLIC'"
        ).fetchone()[0]
        funcs = dict(conn.execute(
            "SELECT p.proname, has_function_privilege('reflex_app', p.oid, 'EXECUTE')"
            " FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace"
            " WHERE n.nspname = 'reflex'"
        ).fetchall())
    assert privs == EXPECTED_APP_PRIVILEGES
    assert all(not ({"TRUNCATE", "REFERENCES", "TRIGGER"} & p) for p in privs.values())
    assert sequences == 0
    assert public == 0
    assert funcs["valid_agent_ids"] and funcs["valid_rule_ids"]
    assert not funcs["ledger_link_guard"]  # REVOKE ALL ... FROM PUBLIC (3.3)


def test_bootstrap_is_idempotent(db):
    from reflex.migrate.main import resolve_paths, run_bootstrap

    with db.connect("super") as conn:
        run_bootstrap(conn, resolve_paths({}).bootstrap_sql)
        run_bootstrap(conn, resolve_paths({}).bootstrap_sql)
        acl = conn.execute(
            "SELECT datacl::text[] FROM pg_database WHERE datname = current_database()"
        ).fetchone()[0]
    grantees = {item.split("=")[0] for item in acl}
    assert "" not in grantees  # no PUBLIC entry: CONNECT and TEMPORARY revoked
    assert {"reflex_migrate", "reflex_app"} <= grantees
