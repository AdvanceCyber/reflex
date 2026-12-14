"""AT-029 (WP-08 part): every admin CLI command built so far (spec 12.8) [REQ-OPS-007,
REQ-PB-002, REQ-PB-005, REQ-DSP-005, REQ-CISO-007, REQ-CISO-008, REQ-CISO-009,
REQ-CISO-014, REQ-CISO-020].

Each command runs in process against a fresh migrated database as
``reflex_app``. Every state-changing command writes exactly one
``config_changed`` with actor ``cli:<command>``; refused commands write
nothing; invalid parameters exit 64 (usage) or 65 (bad input). The kill-switch
toggle and its two refusals (``integrity_failed``, ``test_agent_name_mismatch``)
are covered, as is the 12.5 path through ``ledger verify`` and ``integrity
clear``. Passwords are generated at test time.

Commands built by a later WP are tested here under that WP's marker (spec
14.1, 13.5 AT-029); the last of them, ``reconcile`` and ``reconcile-actions``,
landed at WP-19, so every 12.8 command now has its behaviour.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import secrets

import pytest

from conftest import TEST_AGENT_ID, TEST_AGENT_NAME, insert_run, new_key
from reflex.constants import TENANT_ZERO_ID
from reflex.ledger.append import append_events
from reflex.ledger.events import Event

pytestmark = pytest.mark.at("AT-029")

GOOD = secrets.token_urlsafe(18)  # 24 random characters, generated per test session
OTHER = secrets.token_urlsafe(18)
COMMON_ENTRY = "1q2w3e4r5t6y7u8i9o0p"  # a 20-character entry of the bundled list
FOURTEEN = "abcdefghijklmn"


def _alert(cli, agent_id: str, agent_name: str, *, srcip: str = "203.0.113.9") -> str:
    """Insert an incident and one alert as the superuser; return the alert ID."""
    with cli.db.connect("super") as conn:
        incident = conn.execute(
            "INSERT INTO reflex.incidents (tenant_id, group_key_type, srcip, first_seen,"
            " last_seen, alert_count, max_level) VALUES (%s, 'srcip', %s, now(), now(), 1, 12)"
            " RETURNING id", (TENANT_ZERO_ID, srcip)).fetchone()[0]
        return str(conn.execute(
            "INSERT INTO reflex.alerts (tenant_id, incident_id, manager_name, wazuh_alert_id,"
            " wazuh_timestamp, rule_id, rule_level, rule_description, agent_id, agent_name,"
            " srcip, raw, raw_sha256) VALUES (%s, %s, 'wazuh.manager', %s, now(), '101470', 12,"
            " 'Reflex self-test', %s, %s, %s, '{}'::jsonb, %s) RETURNING id",
            (TENANT_ZERO_ID, incident, secrets.token_hex(8), agent_id, agent_name, srcip,
             hashlib.sha256(b"{}").digest())).fetchone()[0])


def _one_change(cli, before: int, command: str) -> dict:
    """Exactly one new ``config_changed`` since ``before`` entries, by ``cli:<command>``."""
    changes = cli.config_changes()
    assert len(changes) == before + 1, changes[before:]
    _seq, actor_id, payload = changes[-1]
    assert actor_id == f"cli:{command}"
    assert set(payload) == {"setting", "old", "new", "note"}
    return payload


def _refused(result, code: int, error: str) -> dict:
    assert result.code == code, (result.out, result.err)
    body = result.error()
    assert body["error"] == error
    return body


def _make_user(cli, name: str = "marc", *flags: str) -> None:
    result = cli("user", "create", name, *flags, passwords=[GOOD, GOOD])
    assert result.code == 0, result.err


# --------------------------------------------------------------------------
# user and session
# --------------------------------------------------------------------------
def test_user_create_operator(cli):
    before = len(cli.config_changes())
    result = cli("user", "create", "marc", "--operator", passwords=[GOOD, GOOD])
    assert result.code == 0, result.err
    assert result.json()["roles"] == ["operator"]
    (row,) = cli.query("SELECT password_hash, roles_version, tenant_id::text FROM reflex.users"
                       " WHERE username = 'marc'")
    assert row[0].startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    assert row[1] == 1 and row[2] == TENANT_ZERO_ID
    assert cli.query("SELECT role, granted_by FROM reflex.user_roles") == [
        ("operator", "cli:user create")]
    payload = _one_change(cli, before, "user create")
    assert payload["setting"] == "user.marc"
    assert payload["old"] == "null"
    assert json.loads(payload["new"]) == {"active": True, "roles": ["operator"],
                                          "roles_version": 1}
    # Neither the password nor the hash appears anywhere in the ledger or output.
    text = json.dumps(cli.query("SELECT canonical FROM reflex.ledger"))
    assert GOOD not in text and "$argon2id$" not in text
    assert GOOD not in result.out + result.err


@pytest.mark.parametrize(("answers", "error"), [
    ([FOURTEEN, FOURTEEN], "password_too_short"),
    ([COMMON_ENTRY, COMMON_ENTRY], "password_common"),
    ([COMMON_ENTRY.upper(), COMMON_ENTRY.upper()], "password_common"),
    ([GOOD, GOOD + "x"], "password_mismatch"),
], ids=["14-chars", "common", "common-uppercase", "mismatch"])
def test_user_create_password_rules(cli, answers, error):
    before = cli.ledger_count()
    _refused(cli("user", "create", "marc", passwords=answers), 65, error)
    assert cli.query("SELECT count(*) FROM reflex.users") == [(0,)]
    assert cli.ledger_count() == before


def test_user_create_refusals(cli):
    _refused(cli("user", "create", "Alex!"), 65, "invalid_username")
    _make_user(cli)
    before = cli.ledger_count()
    _refused(cli("user", "create", "marc"), 1, "user_exists")
    assert cli.ledger_count() == before
    _refused(cli("user", "create"), 64, "usage")


def test_user_passwd_and_unlock(cli):
    _make_user(cli)
    (old_hash,) = cli.query("SELECT password_hash FROM reflex.users")[0]
    before = len(cli.config_changes())
    result = cli("user", "passwd", "marc", passwords=[OTHER, OTHER])
    assert result.code == 0, result.err
    (new_hash, version) = cli.query("SELECT password_hash, roles_version FROM reflex.users")[0]
    assert new_hash != old_hash and version == 2
    payload = _one_change(cli, before, "user passwd")
    assert (payload["old"], payload["new"]) == ('{"roles_version":1}', '{"roles_version":2}')
    _refused(cli("user", "passwd", "nobody"), 1, "unknown_user")

    cli.execute("UPDATE reflex.users SET failed_login_count = 5,"
                " failed_window_started_at = now(), locked_until = now() + interval '15 minutes'")
    before = len(cli.config_changes())
    assert cli("user", "unlock", "marc").json()["changed"] is True
    assert cli.query("SELECT failed_login_count, failed_window_started_at, locked_until"
                     " FROM reflex.users") == [(0, None, None)]
    payload = _one_change(cli, before, "user unlock")
    assert json.loads(payload["old"])["failed_login_count"] == 5
    assert json.loads(payload["new"]) == {"failed_login_count": 0,
                                          "failed_window_started_at": None,
                                          "locked_until": None}
    # Nothing locked: no change, no entry.
    assert cli("user", "unlock", "marc").json()["changed"] is False
    assert len(cli.config_changes()) == before + 1


def test_user_role_add_remove(cli):
    _make_user(cli, "ops1")
    before = len(cli.config_changes())
    assert cli("user", "role", "add", "ops1", "operator").json()["roles"] == ["operator"]
    payload = _one_change(cli, before, "user role add")
    assert (payload["setting"], payload["old"], payload["new"]) == (
        "user_roles.ops1", "[]", '["operator"]')
    assert cli.query("SELECT roles_version FROM reflex.users") == [(2,)]
    # Adding again changes nothing.
    assert cli("user", "role", "add", "ops1", "operator").json()["changed"] is False
    assert len(cli.config_changes()) == before + 1
    assert cli("user", "role", "remove", "ops1", "operator").json()["roles"] == []
    payload = _one_change(cli, before + 1, "user role remove")
    assert (payload["old"], payload["new"]) == ('["operator"]', "[]")
    assert cli.query("SELECT roles_version FROM reflex.users") == [(3,)]
    _refused(cli("user", "role", "add", "ops1", "approver"), 64, "usage")


def test_session_revoke_all(cli):
    _make_user(cli)
    (user_id,) = cli.query("SELECT id FROM reflex.users")[0]
    for _ in range(2):
        cli.execute(
            "INSERT INTO reflex.sessions (tenant_id, user_id, session_hash, csrf_hash,"
            " roles_version, absolute_expires_at) VALUES (%s, %s, %s, %s, 1,"
            " now() + interval '12 hours')",
            (TENANT_ZERO_ID, user_id, secrets.token_bytes(32), secrets.token_bytes(32)))
    before = len(cli.config_changes())
    result = cli("session", "revoke-all")
    assert result.code == 0 and result.json()["revoked"] == 2
    assert cli.query("SELECT count(*) FROM reflex.sessions WHERE revoked_at IS NULL") == [(0,)]
    payload = _one_change(cli, before, "session revoke-all")
    assert (payload["setting"], payload["old"], payload["new"]) == ("sessions", "open", "revoked")


# --------------------------------------------------------------------------
# approver
# --------------------------------------------------------------------------
def test_approver_add_requires_attestation(cli):
    before = cli.ledger_count()
    _refused(cli("approver", "add", "--tenant", "tenant0", "--display-name", "Alex",
                 "--telegram-user-id", "1000000002"), 1, "attest_2sv_required")
    _refused(cli("approver", "add", "--tenant", "tenant0", "--display-name", "Alex",
                 "--attest-2sv", "2SV on"), 65, "approver_identity_required")
    _refused(cli("approver", "add", "--tenant", "nope", "--display-name", "Alex",
                 "--telegram-user-id", "1", "--attest-2sv", "2SV on"), 65, "unknown_tenant")
    _refused(cli("approver", "add", "--tenant", "tenant0", "--display-name", "Alex",
                 "--telegram-user-id", "-5", "--attest-2sv", "2SV on"), 64, "usage")
    assert cli.query("SELECT count(*) FROM reflex.approvers") == [(0,)]
    assert cli.ledger_count() == before


def test_approver_add_and_remove(cli):
    _make_user(cli)
    before = len(cli.config_changes())
    note = "Telegram 2SV and Reflex sign-in checked 2026-12-13"
    result = cli("approver", "add", "--tenant", "tenant0", "--display-name", "Alex",
                 "--telegram-user-id", "1000000002", "--user", "marc", "--attest-2sv", note)
    assert result.code == 0, result.err
    approver_id = result.json()["approver_id"]
    (row,) = cli.query("SELECT telegram_user_id, active, attest_2sv_at IS NOT NULL,"
                       " attest_2sv_note FROM reflex.approvers")
    assert row == (1000000002, True, True, note)
    assert cli.query("SELECT roles_version FROM reflex.users") == [(2,)]
    payload = _one_change(cli, before, "approver add")
    assert payload["setting"] == f"approver.{approver_id}"
    assert payload["note"] == note

    _refused(cli("approver", "add", "--tenant", "tenant0", "--display-name", "Twin",
                 "--telegram-user-id", "1000000002", "--attest-2sv", "2SV on"),
             1, "approver_exists")

    result = cli("approver", "remove", approver_id)
    assert result.code == 0, result.err
    assert cli.query("SELECT active, deactivated_at IS NOT NULL FROM reflex.approvers") == [
        (False, True)]
    assert cli.query("SELECT roles_version FROM reflex.users") == [(3,)]
    payload = _one_change(cli, before + 1, "approver remove")
    assert json.loads(payload["old"])["active"] is True
    assert json.loads(payload["new"])["active"] is False
    _refused(cli("approver", "remove", approver_id), 1, "approver_not_active")
    _refused(cli("approver", "remove", "not-a-uuid"), 65, "invalid_approver_id")


# --------------------------------------------------------------------------
# allowlist
# --------------------------------------------------------------------------
def test_allowlist_add_list_remove(cli):
    before = len(cli.config_changes())
    result = cli("allowlist", "add", "198.51.100.7", "--category", "home_vpn",
                 "--note", "home egress")
    assert result.code == 0, result.err
    assert result.json()["cidr"] == "198.51.100.7/32"
    payload = _one_change(cli, before, "allowlist add")
    assert payload["setting"] == "allowlist.198.51.100.7/32"
    assert json.loads(payload["new"])["category"] == "home_vpn"

    listed = cli("allowlist", "list", "--category", "home_vpn").lines()
    assert [(e["cidr"], e["note"]) for e in listed] == [("198.51.100.7/32", "home egress")]
    everything = cli("allowlist", "list").lines()
    assert {"critical_infra", "home_vpn"} <= {e["category"] for e in everything}

    _refused(cli("allowlist", "add", "198.51.100.7", "--category", "home_vpn", "--note", "x"),
             1, "allowlist_exists")
    _refused(cli("allowlist", "add", "198.51.100.7/24", "--category", "other", "--note", "x"),
             65, "invalid_allowlist_entry")
    _refused(cli("allowlist", "add", "192.0.2.0/24", "--category", "critical_infra",
                 "--note", "x"), 65, "source_required")
    _refused(cli("allowlist", "add", "192.0.2.0/24", "--category", "critical_infra",
                 "--note", "x", "--source", "host:reflex-host:/etc/resolv.conf",
                 "--fetched-on", "2999-01-01"), 65, "invalid_allowlist_entry")
    _refused(cli("allowlist", "add", "192.0.2.0/24", "--category", "bogus", "--note", "x"),
             64, "usage")
    assert len(cli.config_changes()) == before + 1

    result = cli("allowlist", "add", "192.0.2.0/24", "--category", "critical_infra",
                 "--note", "resolver", "--source", "host:reflex-host:/etc/resolv.conf",
                 "--fetched-on", "2026-12-01")
    assert result.code == 0, result.err
    assert cli("allowlist", "remove", "198.51.100.7/32", "--category", "home_vpn").code == 0
    payload = _one_change(cli, before + 2, "allowlist remove")
    assert payload["new"] == "null"
    _refused(cli("allowlist", "remove", "198.51.100.7", "--category", "home_vpn"),
             1, "allowlist_not_found")


def test_allowlist_sync_critical(cli, tmp_path):
    # The migrated seed equals the bundled file: nothing to do, nothing written.
    before = len(cli.config_changes())
    result = cli("allowlist", "sync-critical")
    assert result.code == 0, result.err
    assert result.json()["changed"] is False
    assert len(cli.config_changes()) == before

    seeds = tmp_path / "seeds"
    seeds.mkdir()
    doc = {"version": 1, "generated_at": "2026-12-13T00:00:00Z", "entries": [
        {"cidr": "149.154.160.0/20", "note": "Telegram Bot API",
         "source": "https://core.telegram.org/resources/cidr.txt", "fetched_on": "2026-12-13"},
        {"cidr": "2001:db8::/32", "note": "documentation range",
         "source": "host:reflex-host:/etc/resolv.conf", "fetched_on": "2026-12-12"},
    ]}
    (seeds / "critical-infra.json").write_text(json.dumps(doc), encoding="utf-8")
    old_count = cli.query("SELECT count(*) FROM reflex.allowlist_entries"
                          " WHERE category = 'critical_infra'")[0][0]
    result = cli("allowlist", "sync-critical", extra={"REFLEX_SEEDS_DIR": str(seeds)})
    assert result.code == 0, result.err
    rows = cli.query("SELECT cidr::text, source FROM reflex.allowlist_entries"
                     " WHERE category = 'critical_infra' ORDER BY cidr")
    assert sorted(r[0] for r in rows) == ["149.154.160.0/20", "2001:db8::/32"]
    payload = _one_change(cli, before, "allowlist sync-critical")
    assert payload["setting"] == "allowlist.critical_infra"
    assert payload["old"].startswith(f"{old_count} entries sha256 ")
    assert payload["new"].startswith("2 entries sha256 ") and len(payload["new"]) == 81

    # An invalid file (future date) changes nothing and exits 65.
    doc["entries"][0]["fetched_on"] = "2999-01-01"
    (seeds / "critical-infra.json").write_text(json.dumps(doc), encoding="utf-8")
    _refused(cli("allowlist", "sync-critical", extra={"REFLEX_SEEDS_DIR": str(seeds)}),
             65, "invalid_critical_infra")
    assert len(cli.query("SELECT 1 FROM reflex.allowlist_entries"
                         " WHERE category = 'critical_infra'")) == 2
    assert len(cli.config_changes()) == before + 1


# --------------------------------------------------------------------------
# playbook
# --------------------------------------------------------------------------
def test_playbook_set_params(cli):
    before = len(cli.config_changes())
    # REQ-PB-002: block_duration_s=30 is rejected by the manifest schema.
    _refused(cli("playbook", "set-params", "P1", "--block-duration-s", "30"), 65,
             "invalid_params")
    _refused(cli("playbook", "set-params", "P1", "--target-agent-ids", "008"), 1,
             "attestation_required")
    # Check 5 precedes the schema (QA ADV-GATE-06): the manager is not the test agent.
    _refused(cli("playbook", "set-params", "P1", "--target-agent-ids", "000"), 1,
             "attestation_required")
    _refused(cli("playbook", "set-params", "P1", "--trigger-rule-ids", "101470,5763"), 64,
             "note_required")
    _refused(cli("playbook", "set-params", "P1"), 64, "no_params")
    _refused(cli("playbook", "set-params", "P9", "--block-duration-s", "120"), 65,
             "unknown_playbook")
    assert len(cli.config_changes()) == before

    result = cli("playbook", "set-params", "P1", "--block-duration-s", "120",
                 "--target-agent-ids", TEST_AGENT_ID)
    assert result.code == 0, result.err
    payload = _one_change(cli, before, "playbook set-params")
    assert payload["setting"] == "playbook.P1.params"
    assert json.loads(payload["old"]) == {"block_duration_s": 3600, "target_agent_ids": [],
                                          "trigger_rule_ids": ["101470"]}
    assert json.loads(payload["new"]) == {"block_duration_s": 120,
                                          "target_agent_ids": [TEST_AGENT_ID],
                                          "trigger_rule_ids": ["101470"]}

    review = "decoder sshd reviewed: srcip from the sshd decoder only"
    result = cli("playbook", "set-params", "P1", "--trigger-rule-ids", "101470,5763",
                 "--note", review)
    assert result.code == 0, result.err
    payload = _one_change(cli, before + 1, "playbook set-params")
    assert payload["note"] == review
    (notes,) = cli.query("SELECT trigger_rule_notes FROM reflex.tenant_playbooks")[0]
    assert notes["5763"] == review and "101470" in notes

    # Removing a rule needs no note and drops its note.
    assert cli("playbook", "set-params", "P1", "--trigger-rule-ids", "101470").code == 0
    (notes,) = cli.query("SELECT trigger_rule_notes FROM reflex.tenant_playbooks")[0]
    assert set(notes) == {"101470"}


def test_playbook_enable_disable_show(cli):
    before = len(cli.config_changes())
    cli.execute("UPDATE reflex.tenant_playbooks SET target_agent_ids = '{008}'")
    _refused(cli("playbook", "enable", "P1"), 1, "attestation_required")
    cli.execute("UPDATE reflex.tenant_playbooks SET target_agent_ids = %s", ([TEST_AGENT_ID],))
    assert len(cli.config_changes()) == before

    result = cli("playbook", "enable", "P1")
    assert result.code == 0, result.err
    payload = _one_change(cli, before, "playbook enable")
    assert (payload["setting"], payload["old"], payload["new"]) == (
        "playbook.P1.enabled", "false", "true")
    assert cli("playbook", "enable", "P1").json()["changed"] is False

    shown = cli("playbook", "show").json()
    assert shown["tenant0"]["P1"]["enabled"] is True
    assert shown["tenant0"]["P1"]["target_agent_ids"] == [TEST_AGENT_ID]
    assert shown["tenant0"]["P1"]["params"] == {"block_duration_s": 3600}

    assert cli("playbook", "disable", "P1").code == 0
    payload = _one_change(cli, before + 1, "playbook disable")
    assert (payload["old"], payload["new"]) == ("true", "false")


def test_playbook_refuses_on_test_agent_gate(cli):
    cli.execute("UPDATE reflex.tenant_playbooks SET target_agent_ids = %s", ([TEST_AGENT_ID],))
    alert_id = _alert(cli, TEST_AGENT_ID, "impostor-01")
    before = cli.ledger_count()
    body = _refused(cli("playbook", "enable", "P1"), 1, "test_agent_name_mismatch")
    assert body["alert_id"] == alert_id
    _refused(cli("playbook", "set-params", "P1", "--block-duration-s", "600"), 1,
             "test_agent_name_mismatch")
    assert cli.ledger_count() == before
    # A matching alert alone does not trip the gate.
    cli.execute("DELETE FROM reflex.alerts")
    _alert(cli, TEST_AGENT_ID, TEST_AGENT_NAME)
    assert cli("playbook", "enable", "P1").code == 0


# --------------------------------------------------------------------------
# dispatch (kill switch), telegram, integrity
# --------------------------------------------------------------------------
def _updated_by(cli, key: str) -> str:
    return cli.query("SELECT updated_by FROM reflex.settings WHERE key = %s", (key,))[0][0]


def test_dispatch_toggle_ledgered(cli):
    before = len(cli.config_changes())
    result = cli("dispatch", "enable")
    assert result.code == 0, result.err
    assert cli.setting("dispatch_enabled") is True
    payload = _one_change(cli, before, "dispatch enable")
    assert (payload["setting"], payload["old"], payload["new"]) == (
        "dispatch_enabled", "false", "true")
    assert _updated_by(cli, "dispatch_enabled") == "cli:dispatch enable"
    assert cli("dispatch", "enable").json()["changed"] is False
    assert len(cli.config_changes()) == before + 1

    assert cli("dispatch", "disable").code == 0
    assert cli.setting("dispatch_enabled") is False
    payload = _one_change(cli, before + 1, "dispatch disable")
    assert (payload["old"], payload["new"]) == ("true", "false")
    assert _updated_by(cli, "dispatch_enabled") == "cli:dispatch disable"


def _gate(failed: bool, **baseline) -> dict:
    return {"failed": failed, "alert_id": None, "detected_at": None,
            "baseline_received_at": baseline.get("at"), "baseline_alert_id": baseline.get("id")}


def test_dispatch_enable_refusals(cli):
    before = cli.ledger_count()
    cli.set_setting("integrity_failed", True)
    _refused(cli("dispatch", "enable"), 1, "integrity_failed")
    cli.set_setting("integrity_failed", False)
    cli.set_setting("test_agent_gate", _gate(True))
    _refused(cli("dispatch", "enable"), 1, "test_agent_name_mismatch")
    cli.set_setting("test_agent_gate", _gate(False))
    # The gate also fails when it runs: a stored mismatching alert from the pin.
    _alert(cli, TEST_AGENT_ID, "someone-else")
    _refused(cli("dispatch", "enable"), 1, "test_agent_name_mismatch")
    assert cli.setting("dispatch_enabled") is False
    assert cli.ledger_count() == before


def test_gate_baseline_excludes_acknowledged_alerts(cli):
    old = _alert(cli, TEST_AGENT_ID, "someone-else")
    (received_at,) = cli.query("SELECT received_at FROM reflex.alerts WHERE id = %s", (old,))[0]
    cli.set_setting("test_agent_gate", _gate(False, at=received_at.isoformat(), id=old))
    assert cli("dispatch", "enable").code == 0


def test_telegram_toggle(cli):
    before = len(cli.config_changes())
    assert cli("telegram", "disable").code == 0
    assert cli.setting("telegram_enabled") is False
    payload = _one_change(cli, before, "telegram disable")
    assert (payload["setting"], payload["old"], payload["new"]) == (
        "telegram_enabled", "true", "false")
    assert cli("status").json()["telegram"] == "disabled"
    assert cli("telegram", "enable").code == 0
    _one_change(cli, before + 1, "telegram enable")


def test_integrity_clear_needs_a_failure_and_a_reason(cli):
    _refused(cli("integrity", "clear", "--reason", "too short"), 64, "invalid_reason")
    _refused(cli("integrity", "clear", "--reason", "nothing to clear here"), 1,
             "integrity_not_failed")
    cli.set_setting("integrity_failed", True)
    before = len(cli.config_changes())
    result = cli("integrity", "clear", "--reason", "false alarm, chain verified intact")
    assert result.code == 0, result.err
    assert result.json()["verify"]["ok"] is True
    assert cli.setting("integrity_failed") is False
    assert cli.setting("dispatch_enabled") is False  # never re-enabled by clear
    payload = _one_change(cli, before, "integrity clear")
    assert (payload["setting"], payload["old"], payload["new"], payload["note"]) == (
        "integrity_failed", "true", "false", "false alarm, chain verified intact")


def test_verify_failure_path_and_recovery(cli):
    # Three entries and the act kill switch lifted, then a superuser tamper at seq 2.
    assert cli("telegram", "disable").code == 0
    assert cli("telegram", "enable").code == 0
    assert cli("dispatch", "enable").code == 0
    with cli.db.connect("super") as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute("UPDATE reflex.ledger SET canonical = replace(canonical,"
                     " 'Telegram enabled', 'Telegram enabXed') WHERE seq = 2")
    before_changes = len(cli.config_changes())

    result = cli("ledger", "verify")
    assert result.code == 1
    out = result.json()
    assert out["ok"] is False and out["first_break_seq"] == 2
    # 12.5: flags set by system:integrity, no ledger entry, one notice.
    assert cli.setting("integrity_failed") is True
    assert cli.setting("dispatch_enabled") is False
    assert _updated_by(cli, "integrity_failed") == "system:integrity"
    assert _updated_by(cli, "dispatch_enabled") == "system:integrity"
    assert cli.setting("last_verify")["trigger"] == "cli"
    assert cli.setting("last_verify")["ok"] is False
    assert cli.query("SELECT desired_text, priority FROM reflex.telegram_messages"
                     " WHERE kind = 'notice'") == [
        ("Reflex notice: LEDGER VERIFY FAILED at seq 2. Act kill switch engaged; "
         "rollbacks continue.", 2)]
    assert len(cli.config_changes()) == before_changes
    status = cli("status").json()
    assert status["integrity_failed"] is True and status["dispatch_enabled"] is False

    _refused(cli("dispatch", "enable"), 1, "integrity_failed")
    body = _refused(cli("integrity", "clear", "--reason", "investigated the tamper"), 1,
                    "ledger_verify_failed")
    assert body["verify"]["first_break_seq"] == 2
    _refused(cli("integrity", "clear", "--reason", "investigated the tamper",
                 "--accept-break", "3"), 1, "ledger_verify_failed")
    assert len(cli.config_changes()) == before_changes

    result = cli("integrity", "clear", "--reason", "investigated the tamper",
                 "--accept-break", "2")
    assert result.code == 0, result.err
    assert result.json()["accepted_break"] == 2
    assert cli.setting("integrity_failed") is False
    _one_change(cli, before_changes, "integrity clear")
    assert cli("dispatch", "enable").code == 0
    assert cli.setting("dispatch_enabled") is True


# --------------------------------------------------------------------------
# status and read-only commands
# --------------------------------------------------------------------------
def test_status_json(cli):
    result = cli("status")
    assert result.code == 0, result.err
    body = result.json()
    assert list(body) == [
        "db", "last_alert_received_at", "intake_stale", "scheduler_last_tick_at", "telegram",
        "dispatch_enabled", "integrity_failed", "test_agent_gate_failed", "ledger_head_seq",
        "last_verify", "last_backup_at", "generated_at"]
    assert body["db"] == "ok"
    assert body["ledger_head_seq"] == 0
    assert body["dispatch_enabled"] is False and body["test_agent_gate_failed"] is False
    assert body["telegram"] == "error"  # seeded poller_status 'starting' (A-32)
    assert result.out.startswith("{\n  ")  # indented


def test_status_db_unreachable(cli):
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        free_port = sock.getsockname()[1]
    result = cli("status", extra={"REFLEX_DB_HOST": "127.0.0.1",
                                  "REFLEX_DB_PORT": str(free_port)})
    assert result.code == 1
    body = result.json()
    assert body["db"] == "unreachable"
    assert body["ledger_head_seq"] is None and body["generated_at"]


def test_ledger_verify_show_export(cli):
    assert cli("dispatch", "enable").code == 0
    result = cli("ledger", "verify")
    assert result.code == 0, result.err
    assert result.json() == {"ok": True, "entries_checked": 1, "head_seq": 1,
                             "first_break_seq": None, "expected_hash": None,
                             "actual_hash": None}
    last = cli.setting("last_verify")
    assert last["trigger"] == "cli" and last["ok"] is True

    shown = cli("ledger", "show", "--seq", "1").json()
    (digest, prev) = cli.query("SELECT hash, prev_hash FROM reflex.ledger WHERE seq = 1")[0]
    assert shown == {"seq": 1, "hash": bytes(digest).hex(), "prev_hash": bytes(prev).hex(),
                     "event_type": "config_changed", "occurred_at": shown["occurred_at"]}
    _refused(cli("ledger", "show", "--seq", "99"), 1, "unknown_seq")
    _refused(cli("ledger", "show", "--seq", "0"), 64, "usage")

    with cli.db.connect("app") as conn, conn.transaction():
        run_id = insert_run(conn, "proposed", srcip="203.0.113.50")
        append_events(conn, Event(event_type="block_expiry_triggered",
                                  tenant_id=TENANT_ZERO_ID, actor_type="system",
                                  actor_id="system:block_expiry", subject={"run_id": run_id},
                                  payload={"block_expires_at": "2099-01-01T00:00:00.000000Z"}))
    lines = cli("ledger", "export", "--run", run_id).lines()
    assert [(e["seq"], e["event_type"], e["subject"]) for e in lines] == [
        (2, "block_expiry_triggered", {"run_id": run_id})]
    assert cli("ledger", "export", "--alert", "7e1a0000-0000-4000-8000-0000000000aa").out == ""
    _refused(cli("ledger", "export", "--run", run_id, "--alert", run_id), 64, "usage")
    _refused(cli("ledger", "export", "--run", "nope"), 65, "invalid_run_id")


def test_ledger_verify_anchors_and_dsn(cli, tmp_path):
    assert cli("dispatch", "enable").code == 0
    bad = tmp_path / "anchors.txt"
    bad.write_text("not an anchor line\n", encoding="utf-8")
    _refused(cli("ledger", "verify", "--anchors", str(bad)), 65, "invalid_anchors")
    (digest,) = cli.query("SELECT hash FROM reflex.ledger WHERE seq = 1")[0]
    good = tmp_path / "good.txt"
    good.write_text(f"reflex-anchor seq=1 hash={bytes(digest).hex()}"
                    " at=2026-12-13T03:05:00.000000Z\n", encoding="utf-8")
    assert cli("ledger", "verify", "--anchors", str(good)).code == 0
    wrong = tmp_path / "wrong.txt"
    wrong.write_text(f"reflex-anchor seq=1 hash={'ab' * 32} at=2026-12-13T03:05:00.000000Z\n",
                     encoding="utf-8")
    cli.execute("DELETE FROM reflex.settings WHERE key = 'last_verify'")
    # --dsn: the restore-test form; it writes nothing and needs no Reflex settings.
    result = cli("ledger", "verify", "--anchors", str(wrong), "--dsn", cli.db.conninfo("super"),
                 extra={"REFLEX_TEST_AGENT_NAME": ""})
    assert result.code == 1 and result.json()["first_break_seq"] == 1
    assert cli.setting("last_verify") is None
    assert cli.setting("integrity_failed") is False


def test_notices_alert_run_show(cli):
    cli.execute("INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id, desired_text,"
                " priority) VALUES (%s, 'notice', 1, %s, 2)",
                (TENANT_ZERO_ID, "Reflex notice: first line\nsecond line"))
    lines = cli("notices", "--since", "2000-01-01T00:00:00Z").lines()
    assert [(n["kind"], n["text"], n["sent_version"], n["failed"]) for n in lines] == [
        ("notice", "Reflex notice: first line", 0, False)]
    assert cli("notices", "--since", "2999-01-01T00:00:00Z").out == ""
    _refused(cli("notices", "--since", "yesterday"), 65, "invalid_since")

    alert_id = _alert(cli, TEST_AGENT_ID, TEST_AGENT_NAME, srcip="203.0.113.77")
    (wazuh_id,) = cli.query("SELECT wazuh_alert_id FROM reflex.alerts WHERE id = %s",
                            (alert_id,))[0]
    shown = cli("alert", "show", "--wazuh-id", wazuh_id).json()
    assert shown["id"] == alert_id and shown["srcip"] == "203.0.113.77"
    assert set(shown) == {"id", "wazuh_alert_id", "received_at", "rule_id", "rule_level",
                          "agent_id", "srcip"}
    _refused(cli("alert", "show", "--wazuh-id", "0.0"), 1, "unknown_alert")

    with cli.db.connect("app") as conn:
        run_id = insert_run(conn, "active", srcip="203.0.113.78")
    run = cli("run", "show", run_id).json()
    assert run["state"] == "active" and run["dispatch_attempts"] == [] and run["card"] is None
    assert "rollback_token" not in json.dumps(run)
    _refused(cli("run", "show", "7e1a0000-0000-4000-8000-0000000000bb"), 1, "unknown_run")


# --------------------------------------------------------------------------
# keys and security
# --------------------------------------------------------------------------
def test_keys_status_and_retire_check(cli):
    secrets_dir = cli.environ["REFLEX_SECRETS_DIR"]
    key1, key2 = new_key(), new_key()
    with open(f"{secrets_dir}/rollback_token_keyring", "w", encoding="utf-8") as fh:
        fh.write(f"v1;active=k2;k2={key2};k1={key1}\n")
    result = cli("keys", "status")
    assert result.code == 0, result.err
    body = result.json()
    assert body["rings"]["rollback"] == {"active": "k2", "kids": ["k2", "k1"]}
    assert body["rings"]["intake"] == "not_mounted"
    assert key1 not in result.out and key2 not in result.out

    with cli.db.connect("app") as conn:
        insert_run(conn, "active", srcip="203.0.113.60", rollback_key_id="k1")
        insert_run(conn, "rolled_back", srcip="203.0.113.61", rollback_key_id="k3")
        insert_run(conn, "failed", srcip="203.0.113.62", rollback_key_id="k3",
                   affected_agents=())
    result = cli("keys", "retire-check", "--ring", "rollback", "--kid", "k1")
    assert result.code == 1 and result.json()["non_terminal_runs"] == 1
    result = cli("keys", "retire-check", "--ring", "rollback", "--kid", "k3")
    assert result.code == 0 and result.json()["retire_ok"] is True
    _refused(cli("keys", "retire-check", "--ring", "intake", "--kid", "k1"), 64,
             "retire_check_rollback_only")
    _refused(cli("keys", "retire-check", "--ring", "rollback", "--kid", "x1"), 65,
             "invalid_kid")


def test_security_leak_scan_db(cli):
    canary = "canary-" + secrets.token_hex(12)
    since = "2000-01-01T00:00:00Z"
    _refused(cli("security", "leak-scan-db", "--since", since, tty=True), 1,
             "stdin_is_terminal")
    result = cli("security", "leak-scan-db", "--since", since, stdin=canary + "\n")
    assert result.code == 0, result.err
    assert result.json() == {"ledger": 0, "telegram_messages": 0, "dispatch_attempts": 0,
                             "runs": 0}
    cli.execute("INSERT INTO reflex.telegram_messages (tenant_id, kind, chat_id, desired_text,"
                " priority) VALUES (%s, 'notice', 1, %s, 2)",
                (TENANT_ZERO_ID, f"Reflex notice: {canary}"))
    result = cli("security", "leak-scan-db", "--since", since, stdin=canary + "\n")
    assert result.code == 1
    assert result.json()["telegram_messages"] == 1
    assert canary not in result.out  # counts only
    # The 10.4 expressions apply without any pattern: a key-ring prefix in a run reason.
    with cli.db.connect("app") as conn:
        insert_run(conn, "denied", srcip="203.0.113.70", state_reason="v1;active=k1;k1=...")
    result = cli("security", "leak-scan-db", "--since", since, stdin="")
    assert result.code == 1 and result.json()["runs"] == 1


# --------------------------------------------------------------------------
# Commands built by later work packages (WP-10 to WP-19)
# --------------------------------------------------------------------------
def test_later_commands_keep_their_usage(cli):
    _refused(cli("ledger", "anchor-now"), 64, "usage")
    _refused(cli("test-agent", "gate-clear"), 64, "usage")
    _refused(cli("security", "leak-export", "--kind", "keys", "--since", "x"), 64, "usage")
    _refused(cli("reconcile", "--ids", "a"), 64, "usage")
    _refused(cli("reconcile-actions"), 64, "usage")


@pytest.mark.wp10
def test_ledger_anchor_now(cli):
    assert cli("dispatch", "enable").code == 0
    result = cli("ledger", "anchor-now", "--reason", "drill anchor for AT-051")
    assert result.code == 0, result.err
    (head_seq, head_hash) = cli.query("SELECT seq, hash FROM reflex.ledger WHERE seq = 1")[0]
    assert result.json() == {"anchored_seq": head_seq, "anchored_hash": bytes(head_hash).hex()}
    assert cli.query("SELECT actor_id FROM reflex.ledger"
                     " WHERE event_type = 'ledger_head_anchored'") == [("cli:ledger anchor-now",)]


def test_test_agent_gate_status_and_clear_when_not_failed(cli):
    result = cli("test-agent", "gate-status")
    assert result.code == 0, result.err
    assert {"failed", "alert_id", "detected_at", "baseline_received_at", "baseline_alert_id",
            "pinned_agent_id", "pinned_agent_name", "mismatches"} == set(result.json())
    _refused(cli("test-agent", "gate-clear", "--reason", "nothing has failed yet"), 1,
             "test_agent_gate_not_failed")


def test_security_leak_export_refuses_a_terminal(cli):
    before = cli.ledger_count()
    result = cli("security", "leak-export", "--kind", "tokens", "--since",
                 "2026-12-01T00:00:00Z", stdout_tty=True)
    _refused(result, 1, "stdout_is_terminal")
    assert result.out == "" and cli.ledger_count() == before


@pytest.mark.wp19
def test_reconcile_actions_clean_on_empty_inputs(cli, tmp_path):
    for name in ("rules.txt", "ar.log", "api.jsonl"):
        (tmp_path / name).write_text("", encoding="utf-8")
    result = cli("reconcile-actions", "--dir", str(tmp_path))
    assert result.code == 0, result.err
    assert result.json() == {"ok": True, "rules": 0, "ar_lines": 0, "api_calls": 0,
                             "drill_denied": 0}


@pytest.mark.wp19
def test_reconcile_clean_on_empty_window(cli, tmp_path):
    (tmp_path / "ids.jsonl").write_text("", encoding="utf-8")
    (tmp_path / "n8n.jsonl").write_text("", encoding="utf-8")
    now = dt.datetime.now(dt.UTC)
    result = cli("reconcile", "--ids", str(tmp_path / "ids.jsonl"), "--n8n-delivered",
                 str(tmp_path / "n8n.jsonl"), "--from",
                 (now - dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                 "--to", now.strftime("%Y-%m-%dT%H:%M:%SZ"))
    assert result.code == 0, result.err
    assert result.json() == {"missing_in_reflex": [], "unmatched_n8n": [],
                             "counts": {"alerts": 0, "n8n_200": 0}, "ok": True}
