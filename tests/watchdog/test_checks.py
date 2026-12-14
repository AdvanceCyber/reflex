"""Every watchdog check against a fake probe; IDs, failure texts and fix steps (erratum E-04)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from reflex.watchdog import checks, config
from watchdog_support import FakeProbe, compose_ps, make_config

ROOT = Path(__file__).resolve().parents[2]
ALL_IDS = [
    "mesh-wt0", "netfilter",
    "compose-db", "compose-reflex-machine", "compose-reflex-operator", "compose-reflex-worker",
    "compose-reflex-backup", "compose-migrate",
    "http-machine-mesh-livez", "http-machine-mesh-healthz",
    "http-machine-local-livez", "http-machine-local-healthz",
    "http-operator-local-livez", "http-operator-local-healthz",
    "worker-heartbeat", "backup-age", "test-agent",
]


def _by_id(results):
    return {r.check_id: r for r in results}


def _healthy_probe(cfg) -> FakeProbe:
    probe = FakeProbe()
    probe.files[str(cfg.backup_status_file)] = json.dumps(
        {"ok": True, "finished_at": "2027-01-15T06:00:00.000000Z", "error": None})
    probe.now_s = 1_800_000_000.0  # 2027-01-15T08:00:00Z
    return probe


def test_all_checks_pass_on_a_healthy_host(tmp_path):
    cfg = make_config(tmp_path)
    results = checks.run_checks(cfg, _healthy_probe(cfg))
    assert [r.check_id for r in results] == ALL_IDS
    bad = [(r.check_id, r.detail) for r in results if not r.ok]
    assert bad == []
    assert _by_id(results)["test-agent"].skipped
    assert _by_id(results)["test-agent"].detail == "not deployed"


def test_default_services_match_compose_yaml():
    text = (ROOT / "deploy" / "reflex-host" / "compose.yaml").read_text(encoding="utf-8")
    block = text.split("\nservices:\n", 1)[1].split("\nnetworks:\n", 1)[0]
    services = set(re.findall(r"^  ([a-z0-9-]+):", block, flags=re.MULTILINE))
    defaults = set(config.DEFAULTS["WATCHDOG_SERVICES"].split(","))
    oneshot = set(config.DEFAULTS["WATCHDOG_ONESHOT_SERVICES"].split(","))
    assert defaults | oneshot == services and not defaults & oneshot


def test_mesh_address_missing(tmp_path):
    cfg = make_config(tmp_path)
    probe = _healthy_probe(cfg)
    probe.mesh_ok = False
    r = _by_id(checks.run_checks(cfg, probe))["mesh-wt0"]
    assert not r.ok and "wt0 does not carry 100.64.0.10" in r.detail
    assert any("netbird status" in s for s in r.fix)
    assert any("never restart the mesh client while management is unreachable" in s for s in r.fix)


def test_netfilter_rule_missing(tmp_path):
    cfg = make_config(tmp_path)
    probe = _healthy_probe(cfg)
    probe.netfilter_rc = 1
    r = _by_id(checks.run_checks(cfg, probe))["netfilter"]
    assert not r.ok and "exit 1" in r.detail
    assert r.fix[0].endswith("/usr/local/sbin/reflex-netfilter.sh apply")


def test_compose_unhealthy_exited_and_missing(tmp_path):
    cfg = make_config(tmp_path)
    probe = _healthy_probe(cfg)
    out = compose_ps({"reflex-worker": ("running", "unhealthy"), "db": ("exited", "")},
                     migrate_exit=1)
    probe.compose_out = "\n".join(line for line in out.splitlines()
                                  if '"reflex-backup"' not in line)
    r = _by_id(checks.run_checks(cfg, probe))
    assert "health unhealthy" in r["compose-reflex-worker"].detail
    assert "state exited" in r["compose-db"].detail
    assert "exit code 1" in r["compose-migrate"].detail
    assert r["compose-reflex-backup"].detail.startswith("no container")
    assert r["compose-reflex-machine"].ok
    fix = r["compose-db"].fix
    assert any("logs --tail 100 db" in s for s in fix)
    assert any("systemctl restart reflex-compose.service" in s for s in fix)


def test_compose_json_array_format(tmp_path):
    cfg = make_config(tmp_path)
    probe = _healthy_probe(cfg)
    probe.compose_out = json.dumps([json.loads(line) for line in compose_ps().splitlines()])
    assert all(r.ok for r in checks.run_checks(cfg, probe) if r.check_id.startswith("compose-"))


def test_compose_ps_failure_fails_every_service(tmp_path):
    cfg = make_config(tmp_path)
    probe = _healthy_probe(cfg)
    probe.compose_rc = 1
    results = [r for r in checks.run_checks(cfg, probe) if r.check_id.startswith("compose-")]
    assert len(results) == 6 and not any(r.ok for r in results)
    assert all("Cannot connect to daemon" in r.detail for r in results)


def test_http_checks_hit_the_right_addresses_and_hosts(tmp_path):
    cfg = make_config(tmp_path)
    probe = _healthy_probe(cfg)
    checks.run_checks(cfg, probe)
    assert set(probe.http_calls) == {
        ("100.64.0.10", 8470, "/livez", "100.64.0.10:8470"),
        ("100.64.0.10", 8470, "/healthz", "100.64.0.10:8470"),
        ("127.0.0.1", 8470, "/livez", "127.0.0.1:8470"),
        ("127.0.0.1", 8470, "/healthz", "127.0.0.1:8470"),
        ("127.0.0.1", 8472, "/livez", "localhost:8472"),
        ("127.0.0.1", 8472, "/healthz", "localhost:8472"),
    }


def test_http_failures(tmp_path):
    cfg = make_config(tmp_path)
    probe = _healthy_probe(cfg)
    probe.http[("100.64.0.10", 8470, "/livez")] = "ConnectionRefusedError"
    probe.http[("127.0.0.1", 8472, "/healthz")] = 503
    r = _by_id(checks.run_checks(cfg, probe))
    mesh = r["http-machine-mesh-livez"]
    assert not mesh.ok and "no answer (ConnectionRefusedError)" in mesh.detail
    assert any("ip -4 addr show must list 100.64.0.10" in s for s in mesh.fix)
    op = r["http-operator-local-healthz"]
    assert not op.ok and "HTTP 503" in op.detail
    assert any("reflex status" in s for s in op.fix)
    assert any("Host: localhost:8472" in s for s in op.fix)
    assert r["http-machine-local-livez"].ok


def test_worker_heartbeat_stale(tmp_path):
    cfg = make_config(tmp_path)
    probe = _healthy_probe(cfg)
    probe.heartbeat_rc = 1
    r = _by_id(checks.run_checks(cfg, probe))["worker-heartbeat"]
    assert not r.ok and "older than 30 s" in r.detail and "95 s old" in r.detail
    argv = next(c for c in probe.calls if "reflex.ops.healthcheck" in c)
    assert argv[-4:] == ["--file", "/run/reflex/heartbeat", "--max-age", "30"]
    assert any("restart reflex-worker" in s for s in r.fix)


@pytest.mark.parametrize("status,needle", [
    ({"ok": True, "finished_at": "2027-01-14T03:00:00.000000Z"}, "29.0 h old (limit 26 h)"),
    ({"ok": False, "finished_at": "2027-01-15T07:00:00.000000Z", "error": "pg_dump_failed"},
     "last backup run failed (pg_dump_failed)"),
    ({"ok": True}, "no finished_at"),
])
def test_backup_age_failures(tmp_path, status, needle):
    cfg = make_config(tmp_path)
    probe = _healthy_probe(cfg)
    probe.files[str(cfg.backup_status_file)] = json.dumps(status)
    r = _by_id(checks.run_checks(cfg, probe))["backup-age"]
    assert not r.ok and needle in r.detail
    assert any("reflex-backup --run-once" in s for s in r.fix)


def test_backup_missing_file_grace_then_failure(tmp_path):
    cfg = make_config(tmp_path)
    probe = _healthy_probe(cfg)
    del probe.files[str(cfg.backup_status_file)]
    probe.mtimes[str(cfg.backup_status_file.parent)] = probe.now_s - 3600
    r = _by_id(checks.run_checks(cfg, probe))["backup-age"]
    assert r.ok and "deployment is new" in r.detail
    probe.mtimes[str(cfg.backup_status_file.parent)] = probe.now_s - 27 * 3600
    r = _by_id(checks.run_checks(cfg, probe))["backup-age"]
    assert not r.ok and "no backup status file" in r.detail


def test_test_agent_configured(tmp_path):
    cfg = make_config(tmp_path, WATCHDOG_TEST_AGENT_CONTAINER="reflex-test-agent")
    probe = _healthy_probe(cfg)
    assert _by_id(checks.run_checks(cfg, probe))["test-agent"].ok
    probe.agent_running = "false"
    r = _by_id(checks.run_checks(cfg, probe))["test-agent"]
    assert not r.ok and "not running" in r.detail and not r.skipped
    probe.agent_running = None
    r = _by_id(checks.run_checks(cfg, probe))["test-agent"]
    assert not r.ok and "No such object" in r.detail
    assert any("reflex-test-agent -f /opt/reflex-test-agent/compose.yaml up -d" in s
               for s in r.fix)


def test_engine_listener_is_off_by_default_and_checks_tcp_when_enabled(tmp_path):
    cfg = make_config(tmp_path)
    assert "engine-listener" not in _by_id(checks.run_checks(cfg, _healthy_probe(cfg)))
    cfg = make_config(tmp_path, WATCHDOG_ENGINE_CHECK_ENABLED="1", WATCHDOG_ENGINE_ADDR="100.64.0.20:8471")
    probe = _healthy_probe(cfg)
    assert _by_id(checks.run_checks(cfg, probe))["engine-listener"].ok
    probe.tcp_error = "TimeoutError"
    r = _by_id(checks.run_checks(cfg, probe))["engine-listener"]
    assert not r.ok and "TimeoutError" in r.detail
    assert any("nginx -t" in s for s in r.fix) and any("Access Control > Policies" in s for s in r.fix)


def test_only_runs_the_requested_checks(tmp_path):
    cfg = make_config(tmp_path)
    probe = _healthy_probe(cfg)
    results = checks.run_checks(cfg, probe, only=["netfilter", "compose-db"])
    assert [r.check_id for r in results] == ["netfilter", "compose-db"]
    assert not probe.http_calls


def test_every_fix_step_names_a_host(tmp_path):
    cfg = make_config(tmp_path)
    cfg_steps = [
        *checks.fix_compose("db"), *checks.FIX_HEARTBEAT, *checks.fix_mesh(cfg),
        *checks.FIX_NETFILTER, *checks.fix_backup(Path("/x")), *checks.fix_test_agent("c"),
        *checks.fix_http(8470, "127.0.0.1", "127.0.0.1:8470", "reflex-machine", "/healthz"),
        *checks.fix_engine(cfg, "100.64.0.20", 8471),
    ]
    # The first step of each group says where to run it (the Reflex host or the n8n host).
    for first in (checks.fix_compose("db")[0], checks.FIX_HEARTBEAT[0], checks.fix_mesh(cfg)[0],
                  checks.FIX_NETFILTER[0], checks.fix_backup(Path("/x"))[0],
                  checks.fix_test_agent("c")[0], checks.fix_engine(cfg, "1.2.3.4", 1)[0]):
        assert first.startswith(("On the Reflex host, as root", "On the n8n host, as root"))
    assert all(len(s) < 400 for s in cfg_steps)
