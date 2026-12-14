"""deploy/reflex-host/compose.yaml and reflex.env against spec 1.2 / 1.3 (WP-11 done-check part 1).

[REQ-OPS-001, REQ-SEC-001, REQ-SEC-008, REQ-SEC-010, REQ-OPS-011, REQ-CISO-029]

``docker compose config`` with test values must succeed and resolve to the
1.2 table: users, publishes, networks, per-service secrets, volumes,
hardening and healthchecks. Supports AT-018 (publishes), AT-022 and AT-028
(hardening, secrets as files).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess

import deploy_support
import pytest
from deploy_support import H2, ROOT, write_image_env

from reflex.config import load_settings

# Shared fixtures (deploy_support), bound here so pytest finds them.
compose = deploy_support.compose
docker_required = deploy_support.docker_required

pytestmark = [
    pytest.mark.wp11,
    pytest.mark.at("AT-018"),
    pytest.mark.at("AT-022"),
    pytest.mark.at("AT-028"),
]

APP = ("migrate", "reflex-machine", "reflex-operator", "reflex-worker", "reflex-backup")
USERS = {
    "db": "999:999",
    "migrate": "10001:10105",
    "reflex-machine": "10001:10101",
    "reflex-operator": "10001:10102",
    "reflex-worker": "10001:10103",
    "reflex-backup": "10001:10104",
}
SECRETS = {
    "db": {"db_superuser_password"},
    "migrate": {"db_superuser_password", "db_owner_password", "db_app_scram_verifier"},
    "reflex-machine": {
        "db_app_password",
        "intake_hmac_keyring",
        "engine_jwt_keyring",
        "rollback_token_keyring",
    },
    "reflex-operator": {"db_app_password", "session_secret"},
    "reflex-worker": {
        "db_app_password",
        "dispatch_jwt_key",
        "rollback_token_keyring",
        "telegram_bot_token",
        "abuseipdb_api_key",
        "greynoise_api_key",
    },
    "reflex-backup": {"db_app_password"},
}
SERVICE_DIR = {
    "db": "db",
    "migrate": "migrate",
    "reflex-machine": "machine",
    "reflex-operator": "operator",
    "reflex-worker": "worker",
    "reflex-backup": "backup",
}


def test_config_quiet_passes_with_test_values(docker_required, tmp_path):
    proc = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(H2 / "compose.yaml"),
            "--env-file",
            str(write_image_env(tmp_path)),
            "config",
            "-q",
            "--no-env-resolution",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr


def test_config_refuses_unset_image_variables(docker_required):
    env = {k: v for k, v in os.environ.items() if k not in ("REFLEX_IMAGE", "REFLEX_PG_IMAGE")}
    proc = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(H2 / "compose.yaml"),
            "config",
            "-q",
            "--no-env-resolution",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        cwd=H2,
    )
    assert proc.returncode != 0
    assert "REFLEX_IMAGE" in proc.stderr and "REFLEX_PG_IMAGE" in proc.stderr


def test_project_dir_env_symlink_supplies_the_image_values(docker_required, tmp_path):
    """deploy.sh links /opt/reflex/.env -> image.env, so ExecStop and runbook commands work."""
    shutil.copy(H2 / "compose.yaml", tmp_path / "compose.yaml")
    write_image_env(tmp_path)
    (tmp_path / ".env").symlink_to("image.env")
    proc = subprocess.run(
        [
            "docker",
            "compose",
            "-p",
            "reflex",
            "-f",
            str(tmp_path / "compose.yaml"),
            "config",
            "-q",
            "--no-env-resolution",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        cwd="/",
    )
    assert proc.returncode == 0, proc.stderr


def test_project_name_and_services(compose):
    assert compose["name"] == "reflex"
    assert set(compose["services"]) == set(USERS)


def test_images_pinned(compose):
    svc = compose["services"]
    assert svc["db"]["image"] == "reflex-postgres:ci"  # erratum E-02: derived, built by deploy.sh
    for name in APP:
        assert svc[name]["image"] == "reflex:ci"


def test_users_and_db_group_add(compose):
    svc = compose["services"]
    for name, user in USERS.items():
        assert svc[name]["user"] == user, name
    assert [str(g) for g in svc["db"]["group_add"]] == ["10106"]
    for name in APP:
        assert "group_add" not in svc[name]


def test_publishes_are_exactly_the_three(compose):
    found = set()
    for name, spec in compose["services"].items():
        for p in spec.get("ports", []):
            found.add((name, p["host_ip"], str(p["published"]), p["target"]))
    assert found == {
        ("reflex-machine", "100.64.0.10", "8470", 8470),
        ("reflex-machine", "127.0.0.1", "8470", 8470),
        ("reflex-operator", "127.0.0.1", "8472", 8472),
    }


def test_networks(compose):
    nets = compose["networks"]
    assert nets["backend"]["internal"] is True
    assert nets["edge"].get("internal") in (None, False)
    assert nets["edge"]["ipam"]["config"] == [
        {"subnet": "10.247.72.0/24", "gateway": "10.247.72.1"}
    ]
    svc = compose["services"]
    expect = {
        "db": {"backend"},
        "migrate": {"backend"},
        "reflex-backup": {"backend"},
        "reflex-machine": {"backend", "edge"},
        "reflex-operator": {"backend", "edge"},
        "reflex-worker": {"backend", "edge"},
    }
    for name, nets_ in expect.items():
        assert set(svc[name]["networks"]) == nets_, name


def test_hardening_on_every_service(compose):
    for name, spec in compose["services"].items():
        assert spec["read_only"] is True, name
        assert spec["cap_drop"] == ["ALL"], name
        assert "cap_add" not in spec, name
        assert spec["security_opt"] == ["no-new-privileges:true"], name
        assert spec.get("privileged") in (None, False), name
        assert spec.get("network_mode") is None, name
        assert spec["logging"] == {
            "driver": "json-file",
            "options": {"max-size": "10m", "max-file": "5"},
        }, name
        assert spec["restart"] == ("no" if name == "migrate" else "unless-stopped"), name


def test_secrets_per_service_are_files_under_their_own_directory(compose):
    top = compose["secrets"]
    for name, wanted in SECRETS.items():
        mounted = compose["services"][name].get("secrets", [])
        assert {s["target"] for s in mounted} == wanted, name
        for s in mounted:
            path = top[s["source"]]["file"]
            assert path == f"/opt/reflex/secrets/{SERVICE_DIR[name]}/{s['target']}", (name, path)
    used = {s["source"] for spec in compose["services"].values() for s in spec.get("secrets", [])}
    assert used == set(top)


def test_no_secret_in_environment(compose):
    for name, spec in compose["services"].items():
        for key in spec.get("environment") or {}:
            assert not key.endswith(("PASSWORD", "_KEY", "TOKEN", "SECRET")), (name, key)
    db_env = compose["services"]["db"]["environment"]
    assert db_env["POSTGRES_PASSWORD_FILE"] == "/run/secrets/db_superuser_password"
    assert db_env["POSTGRES_HOST_AUTH_METHOD"] == "scram-sha-256"
    assert db_env["POSTGRES_INITDB_ARGS"] == "--auth-local=peer --auth-host=scram-sha-256"
    for name in APP:
        files = [
            e["path"] if isinstance(e, dict) else e for e in compose["services"][name]["env_file"]
        ]
        assert files == ["/opt/reflex/reflex.env"], name


def test_volumes_and_mounts(compose):
    svc = compose["services"]

    def mounts(name):
        return {
            (m["source"], m["target"], bool(m.get("read_only")))
            for m in svc[name].get("volumes", [])
        }

    assert mounts("db") == {("reflex-pgdata", "/var/lib/postgresql/data", False)}
    assert mounts("reflex-worker") == {
        ("/var/log/reflex", "/var/log/reflex", False),
        ("reflex-backup-status", "/var/lib/reflex-backup-status", True),
        ("/opt/reflex/exchange", "/exchange", True),
    }
    assert mounts("reflex-backup") == {
        ("/var/backups/reflex", "/backups", False),
        ("reflex-backup-status", "/status", False),
        ("/opt/reflex/backup-age-recipient.txt", "/app/backup-age-recipient.txt", True),
    }
    for name in ("migrate", "reflex-machine", "reflex-operator"):
        assert mounts(name) == set(), name
    # restore-test.sh and AT-026 address the status volume by its project-scoped name.
    assert compose["volumes"]["reflex-backup-status"]["name"] == "reflex_reflex-backup-status"


def test_tmpfs_and_dependencies(compose):
    svc = compose["services"]
    for name in APP:
        assert "/run/reflex:size=1m,mode=0770,uid=10001,gid=10001" in svc[name]["tmpfs"], name
        assert svc[name]["depends_on"]["db"]["condition"] == "service_healthy", name
        if name != "migrate":
            assert (
                svc[name]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
            ), name
    assert "migrate" not in svc["migrate"]["depends_on"]


def test_commands_and_healthchecks(compose):
    svc = compose["services"]
    assert svc["migrate"]["command"] == ["reflex-migrate"]
    assert svc["reflex-worker"]["command"] == ["reflex-worker"]
    assert svc["reflex-backup"]["command"] == ["reflex-backup"]
    for name, port, host in (
        ("reflex-machine", "8470", "127.0.0.1:8470"),
        ("reflex-operator", "8472", "localhost:8472"),
    ):
        cmd = svc[name]["command"]
        assert cmd[:2] == ["uvicorn", f"reflex.web.{name.split('-')[1]}_app:app"]
        assert cmd[cmd.index("--port") + 1] == port
        for flag in ("--no-proxy-headers", "--no-server-header", "--no-access-log"):
            assert flag in cmd
        test = svc[name]["healthcheck"]["test"]
        assert test[test.index("--host-header") + 1] == host
    assert "--max-age" in svc["reflex-worker"]["healthcheck"]["test"]
    assert svc["db"]["healthcheck"]["test"][:2] == ["CMD", "pg_isready"]
    assert "healthcheck" not in svc["migrate"] or svc["migrate"]["healthcheck"].get("disable")


# ---------------------------------------------------------------- reflex.env


def _env_lines() -> dict[str, str]:
    out = {}
    for line in (H2 / "reflex.env.example").read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            key, sep, value = line.partition("=")
            assert sep, line
            out[key] = value
    return out


def test_reflex_env_is_non_secret_and_parses():
    values = _env_lines()
    for key in values:
        assert key.startswith("REFLEX_"), key
        assert not key.endswith(("PASSWORD", "_KEY", "TOKEN", "SECRET")), key
    settings = load_settings({**values, "REFLEX_SECRETS_DIR": "/run/secrets"})
    assert settings.intake_key_bindings["k1"].manager == "wazuh.manager"
    assert settings.telegram_bot_id == 1000000001
    assert str(settings.operator_forward_gateway) == "10.247.72.1"
    assert settings.engine_base_url == "http://100.64.0.20:8471"
    # Unpinned (None) until WP-24 pins the enrolled test agent; then a non-production ID that the
    # other two pin files name too (scripts/test-agent/pins.py).
    if settings.test_agent_id is not None:
        assert settings.test_agent_id not in {"000", "005", "008", "010", "011", "012"}
        assert f'"test_agent_id": "{settings.test_agent_id}"' in (ROOT / "n8n/workflows/config.json").read_text()
        assert f"agent:id:{settings.test_agent_id}" in (ROOT / "wazuh/rbac/policy.json").read_text()


def test_reflex_env_keys_are_documented_in_env_example():
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    for key in _env_lines():
        assert f"{key}=" in example, key


def test_compose_file_installed_path_and_mode_in_deploy_script():
    text = (H2 / "deploy.sh").read_text(encoding="utf-8")
    assert (
        'install -o root -g root -m 0640 "$REPO/deploy/reflex-host/compose.yaml" "$BASE/compose.yaml"'
        in text
    )
    assert 'install -o root -g root -m 0640 "$SITE_DIR/reflex.env" "$BASE/reflex.env"' in text


def test_machine_api_is_published_on_the_site_mesh_address_only():
    """The mesh address is site config (image.env from site.env), never a literal in compose.yaml."""
    text = (H2 / "compose.yaml").read_text(encoding="utf-8")
    assert '"${REFLEX_MESH_IP:?set by deploy.sh}:8470:8470"' in text
    assert not re.search(r"\b100\.\d+\.\d+\.\d+:8470", text)
