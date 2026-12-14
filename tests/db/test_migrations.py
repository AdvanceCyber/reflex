"""AT-016: reflex-migrate on an empty PostgreSQL 16 builds the schema and seeds (spec 3.2, 3.6).

[REQ-DATA-001, REQ-DATA-002, REQ-DATA-004, REQ-PB-001, REQ-PB-005, REQ-CISO-008, REQ-CISO-009]
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path

import psycopg
import pytest
import rfc8785

from conftest import ROOT, create_database
from reflex.constants import TENANT_ZERO_ID, TENANT_ZERO_SLUG

pytestmark = pytest.mark.at("AT-016")

EXPECTED_TABLES = {
    "tenants", "users", "user_roles", "approvers", "incidents", "alerts", "playbooks",
    "playbook_versions", "tenant_playbooks", "allowlist_entries", "runs", "approvals",
    "decisions", "nonces", "nonce_claims", "callback_receipts", "dispatch_attempts",
    "telegram_messages", "telegram_state", "sessions", "enrichment_cache", "settings",
    "ledger", "ledger_head", "alembic_version",
}
# Tables without tenant_id: global, single-row, or deployment-wide by design (3.2).
TENANTLESS = {
    "tenants", "playbooks", "playbook_versions", "telegram_state", "enrichment_cache",
    "ledger_head", "alembic_version", "settings",
}


def _rows(conn: psycopg.Connection, query: str, params=()) -> list[tuple]:
    return conn.execute(query, params).fetchall()


def test_every_table_exists_owned_by_reflex_owner(db):
    with db.connect("super") as conn:
        rows = _rows(
            conn, "SELECT tablename, tableowner FROM pg_tables WHERE schemaname = 'reflex'"
        )
    assert {r[0] for r in rows} == EXPECTED_TABLES
    assert {r[1] for r in rows} == {"reflex_owner"}


def test_functions_and_triggers_owned_by_reflex_owner(db):
    with db.connect("super") as conn:
        owners = _rows(
            conn,
            "SELECT p.proname, pg_get_userbyid(p.proowner), p.prosecdef, p.proconfig"
            " FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace"
            " WHERE n.nspname = 'reflex'",
        )
        triggers = {r[0] for r in _rows(
            conn,
            "SELECT tgname FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid"
            " JOIN pg_namespace n ON n.oid = c.relnamespace"
            " WHERE n.nspname = 'reflex' AND NOT t.tgisinternal",
        )}
    by_name = {r[0]: r for r in owners}
    assert set(by_name) == {
        "valid_agent_ids", "valid_rule_ids", "ledger_link_guard", "reject_mutation",
        "ledger_head_guard", "runs_guard",
    }
    for name, owner, secdef, config in owners:
        assert owner == "reflex_owner", name
        assert config == ["search_path=reflex, pg_temp"], name  # CISO N-03, pg_temp last
        assert secdef == (name == "ledger_link_guard"), name  # only the link guard (CISO-023)
    assert triggers == {
        "ledger_link_guard", "ledger_no_update_delete", "ledger_no_truncate",
        "ledger_head_no_delete", "ledger_head_no_truncate", "ledger_head_update_guard",
        "playbook_versions_immutable", "runs_guard", "runs_no_delete",
    }


def test_every_primary_key_is_uuid_except_ledger_seq(db):
    with db.connect("super") as conn:
        rows = _rows(
            conn,
            "SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod)"
            " FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid"
            " JOIN pg_namespace n ON n.oid = c.relnamespace"
            " JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY(i.indkey)"
            " WHERE i.indisprimary AND n.nspname = 'reflex'",
        )
        defaults = dict(_rows(
            conn,
            "SELECT table_name, column_default FROM information_schema.columns"
            " WHERE table_schema = 'reflex' AND column_name = 'id'",
        ))
    pks = {(r[0], r[1]): r[2] for r in rows}
    assert pks.pop(("ledger", "seq")) == "bigint"
    assert pks.pop(("alembic_version", "version_num")).startswith("character varying")
    assert all(col == "id" and typ == "uuid" for (_t, col), typ in pks.items()), pks
    assert {t for t, _ in pks} == EXPECTED_TABLES - {"ledger", "alembic_version"}
    for table, default in defaults.items():
        if table in ("telegram_state", "ledger_head"):
            assert default.startswith("'00000000-0000-4000-8000-"), table  # fixed single row
        else:
            assert default == "gen_random_uuid()", table


def test_every_timestamp_is_timestamptz(db):
    with db.connect("super") as conn:
        bad = _rows(
            conn,
            "SELECT table_name, column_name, data_type FROM information_schema.columns"
            " WHERE table_schema = 'reflex' AND data_type IN"
            " ('timestamp without time zone', 'time without time zone', 'time with time zone')",
        )
        tz_count = conn.execute(
            "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'reflex'"
            " AND data_type = 'timestamp with time zone'"
        ).fetchone()[0]
    assert bad == []
    assert tz_count > 40


def test_tenant_owned_rows_reference_tenants(db):
    with db.connect("super") as conn:
        cols = _rows(
            conn,
            "SELECT table_name, is_nullable FROM information_schema.columns"
            " WHERE table_schema = 'reflex' AND column_name = 'tenant_id'",
        )
        fks = {r[0] for r in _rows(
            conn,
            "SELECT tc.table_name FROM information_schema.table_constraints tc"
            " JOIN information_schema.constraint_column_usage u"
            "   ON u.constraint_name = tc.constraint_name AND u.table_schema = tc.table_schema"
            " WHERE tc.table_schema = 'reflex' AND tc.constraint_type = 'FOREIGN KEY'"
            "   AND u.table_name = 'tenants' AND u.column_name = 'id'",
        )}
    nullable = dict(cols)
    assert set(nullable) == EXPECTED_TABLES - TENANTLESS | {"settings"}
    for table, is_nullable in nullable.items():
        assert is_nullable == ("YES" if table == "settings" else "NO"), table  # NULL = deployment
        assert table in fks, table


def test_seeds_tenant_zero_and_p1(db):
    manifest = json.loads((ROOT / "seeds" / "playbook-p1-v1.json").read_text(encoding="utf-8"))
    with db.connect("app") as conn:
        tenant = conn.execute("SELECT id::text, slug, name FROM reflex.tenants").fetchall()
        pv = conn.execute(
            "SELECT p.key, p.name, pv.version, pv.manifest, pv.manifest_sha256, pv.status"
            " FROM reflex.playbook_versions pv JOIN reflex.playbooks p ON p.id = pv.playbook_id"
        ).fetchall()
        tp = conn.execute(
            "SELECT enabled, block_duration_s, target_agent_ids, trigger_rule_ids,"
            " trigger_rule_notes, updated_by, tenant_id::text FROM reflex.tenant_playbooks"
        ).fetchall()
    assert tenant == [(TENANT_ZERO_ID, TENANT_ZERO_SLUG, "Estate (tenant zero)")]
    assert len(pv) == 1
    key, name, version, stored, sha, status = pv[0]
    assert (key, name, version, status) == ("P1", "Block attacking IP", 1, "published")
    assert stored == manifest
    assert bytes(sha) == hashlib.sha256(rfc8785.dumps(manifest)).digest()
    assert tp == [(
        False, 3600, [], ["101470"],
        {"101470": "Reflex self-test rule; srcip comes only from the marker written by "
                   "emit-alert.sh on the pinned test agent"},
        "seed", TENANT_ZERO_ID,
    )]


def test_seeds_allowlists_settings_and_telegram_state(db):
    critical = json.loads((ROOT / "seeds" / "critical-infra.json").read_text(encoding="utf-8"))
    with db.connect("app") as conn:
        own = conn.execute(
            "SELECT cidr::text, note FROM reflex.allowlist_entries"
            " WHERE category = 'own_server' ORDER BY cidr"
        ).fetchall()
        crit = conn.execute(
            "SELECT cidr::text, note, source, fetched_on::text FROM reflex.allowlist_entries"
            " WHERE category = 'critical_infra' ORDER BY cidr"
        ).fetchall()
        settings = dict(conn.execute(
            "SELECT key, value FROM reflex.settings WHERE tenant_id IS NULL"
        ).fetchall())
        tg = conn.execute("SELECT bot_id, update_offset FROM reflex.telegram_state").fetchall()
        head = conn.execute("SELECT seq, hash FROM reflex.ledger_head").fetchall()
    assert own == []  # the estate's own servers are site data, added with `reflex allowlist add`
    assert sorted(crit) == sorted(
        (e["cidr"], e["note"], e["source"], e["fetched_on"]) for e in critical["entries"]
    )
    assert settings == {
        "dispatch_enabled": False,
        "integrity_failed": False,
        "telegram_enabled": True,
        "action_attestation": False,
        "test_agent_gate": {"failed": False, "alert_id": None, "detected_at": None,
                            "baseline_received_at": None, "baseline_alert_id": None},
    }
    assert tg == [(1000000001, 0)]
    assert head == [(0, bytes(32))]


def test_published_manifest_update_rejected(db):
    # As the owner and as the superuser the immutability trigger fires (REQ-PB-001).
    for role in ("owner", "super"):
        with db.connect(role) as conn:
            with pytest.raises(psycopg.errors.RaiseException, match="not allowed"):
                conn.execute(
                    "UPDATE reflex.playbook_versions SET manifest = manifest || '{\"x\":1}'"
                )
            with pytest.raises(psycopg.errors.RaiseException, match="not allowed"):
                conn.execute("DELETE FROM reflex.playbook_versions")
    # reflex_app has SELECT only.
    with db.connect("app") as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE reflex.playbook_versions SET status = 'published'")


@pytest.mark.parametrize("path", ["//evil.example/x", "https://x", "/webhook/other", None])
def test_manifest_webhook_check_rejects_bad_paths(db, path):
    with db.connect("owner") as conn:
        pid = conn.execute("SELECT id FROM reflex.playbooks WHERE key = 'P1'").fetchone()[0]
        manifest = {"act_webhook": path, "rollback_webhook": "/webhook/reflex-p1-rollback"}
        if path is None:
            del manifest["act_webhook"]
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute(
                "INSERT INTO reflex.playbook_versions (playbook_id, version, manifest,"
                " manifest_sha256) VALUES (%s, 2, %s::jsonb, %s)",
                (pid, json.dumps(manifest), bytes(32)),
            )


def test_seed_constants_match_reflex_constants():
    import importlib.util


    spec = importlib.util.spec_from_file_location(
        "seed0002", ROOT / "migrations" / "versions" / "0002_seed.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.TENANT_ZERO_ID == TENANT_ZERO_ID
    assert module.TENANT_ZERO_SLUG == TENANT_ZERO_SLUG
    assert not hasattr(module, "TELEGRAM_BOT_ID")  # REFLEX_TELEGRAM_BOT_ID, passed by reflex-migrate


def _run_migrate(env: dict[str, str]) -> subprocess.CompletedProcess:
    full = {"PATH": os.environ.get("PATH", ""), **env}
    return subprocess.run(
        [sys.executable, "-m", "reflex.migrate.main"],
        env=full, capture_output=True, text=True, timeout=120, check=False,
    )


def test_reflex_migrate_on_empty_database_and_rerun(migrated):
    """The console entry point on an empty database, then again (idempotent)."""
    name = f"e_{secrets.token_hex(6)}"
    create_database(migrated.server, name)
    env = migrated.environ(name)
    first = _run_migrate(env)
    assert first.returncode == 0, first.stdout + first.stderr
    lines = [json.loads(line) for line in first.stdout.splitlines() if line.strip()]
    events = [x["event"] for x in lines if x["event"].startswith("migrate_")]
    assert events == ["migrate_bootstrap_done", "migrate_logins_set", "migrate_done"]
    assert any("Running upgrade  -> 0001" in x.get("msg", "") for x in lines)
    assert any("Running upgrade 0001 -> 0002" in x.get("msg", "") for x in lines)
    assert any("Running upgrade 0002 -> 0003" in x.get("msg", "") for x in lines)  # E-04
    second = _run_migrate(env)
    assert second.returncode == 0, second.stdout + second.stderr
    with psycopg.connect(migrated.server.conninfo(name), autocommit=True) as conn:
        assert conn.execute("SELECT version_num FROM reflex.alembic_version").fetchall() == [
            ("0003",)
        ]
        assert conn.execute("SELECT count(*) FROM reflex.tenants").fetchone()[0] == 1
    # No secret value reaches the log lines.
    for value in (migrated.owner_password, migrated.app_verifier, migrated.server.password):
        assert value not in first.stdout + first.stderr + second.stdout + second.stderr


def test_reflex_migrate_config_errors_exit_78(migrated, tmp_path: Path):
    name = f"e_{secrets.token_hex(6)}"
    env = migrated.environ(name)
    env["REFLEX_SECRETS_DIR"] = str(tmp_path)  # no secret files at all
    result = _run_migrate(env)
    assert result.returncode == 78
    assert "config_error" in result.stdout
    # A verifier that is not SCRAM-SHA-256 is refused before any connection.
    for secret in ("db_superuser_password", "db_owner_password"):
        (tmp_path / secret).write_text("x" * 32 + "\n", encoding="utf-8")
    (tmp_path / "db_app_scram_verifier").write_text("md5abcdef\n", encoding="utf-8")
    result = _run_migrate(env)
    assert result.returncode == 78
    assert "db_app_scram_verifier" in result.stdout


def test_reflex_migrate_database_failure_exits_1(migrated):
    env = migrated.environ(f"missing_{secrets.token_hex(4)}")  # database does not exist
    env["REFLEX_DB_PORT"] = str(migrated.server.port)
    result = subprocess.run(
        [sys.executable, "-c",
         "import reflex.migrate.main as m; m.CONNECT_ATTEMPTS = 1; raise SystemExit(m.main([]))"],
        env={"PATH": os.environ.get("PATH", ""), **env},
        capture_output=True, text=True, timeout=60, check=False,
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert "migrate_failed" in result.stdout
