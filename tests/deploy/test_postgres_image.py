"""deploy/postgres/Dockerfile, the derived db image of erratum E-02.

[REQ-CISO-029, REQ-SEC-010, REQ-SEC-008, REQ-DATA-006]

The stock ``postgres:16`` digest fails the 10.6 image-scan gate (AT-023 part 2),
so ``db`` runs ``reflex-postgres``: the same digest-pinned base with the Debian
updates applied and gosu removed. Static checks always run. The image checks
need ``reflex-postgres:ci`` (``docker build -f deploy/postgres/Dockerfile -t
reflex-postgres:ci .``) and the full-path check also ``reflex:ci``; without them
they skip locally and fail in CI.

The full-path check starts ``db`` with the flags of the resolved compose.yaml
(user, group_add, read-only root, no capabilities, tmpfs, environment) on an
empty named volume, with its secret file ``0440 root:10106`` as render-secrets.sh
writes it, runs the real ``reflex-migrate`` as the ``migrate`` service does, and
restarts ``db`` on the initialised volume: the entrypoint never needs gosu.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import time

import deploy_support
import pytest
from conftest import REQUIRED_SITE_ENV
from deploy_support import DEPLOY, H2, lock_digest

from reflex.crypto import scram

# Shared fixtures (deploy_support), bound here so pytest finds them.
docker_required = deploy_support.docker_required
db_image = deploy_support.db_image
compose = deploy_support.compose

pytestmark = [pytest.mark.wp11, pytest.mark.at("AT-023")]

DOCKERFILE = DEPLOY / "postgres" / "Dockerfile"
REFLEX_IMAGE = os.environ.get("REFLEX_TEST_IMAGE", "reflex:ci")


def _instructions() -> list[str]:
    return [
        ln
        for ln in DOCKERFILE.read_text(encoding="utf-8").splitlines()
        if re.match(r"^[A-Z]+\s", ln)
    ]


# ------------------------------------------------------------------ static


def test_from_is_the_locked_postgres_digest_then_scratch():
    """The patched stage is FROM the locked digest; the final stage flattens it."""
    froms = [ln for ln in _instructions() if ln.startswith("FROM ")]
    assert froms == [f"FROM postgres:16@{lock_digest('postgres')} AS patched", "FROM scratch"]
    assert "COPY --from=patched / /" in _instructions()


def test_ends_as_999_and_only_upgrades_and_removes_gosu_and_the_snakeoil_key():
    text = DOCKERFILE.read_text(encoding="utf-8")
    users = [ln for ln in _instructions() if ln.startswith("USER ")]
    assert users[-1] == "USER 999:999"  # trivy DS-0002; the db service sets 999:999 too
    assert "apt-get upgrade -y --no-install-recommends" in text
    assert "rm -rf /var/lib/apt/lists/*" in text
    assert "/usr/local/bin/gosu" in text and "gosu still present" in text
    assert "/etc/ssl/private/ssl-cert-snakeoil.key" in text  # Trivy secret finding (E-02)
    assert not re.search(r"apt-get\s+(-\S+\s+)*install\b", text)  # no new packages
    assert "apt-mark hold" in text and '"$PG_VERSION"' in text  # server binaries = the base's
    assert 'ENTRYPOINT ["docker-entrypoint.sh"]' in text and 'CMD ["postgres"]' in text


def test_deploy_builds_and_records_the_derived_image():
    text = (H2 / "deploy.sh").read_text(encoding="utf-8")
    assert 'pg_image="reflex-postgres:16-${commit:0:12}"' in text
    assert 'docker build -f "$REPO/deploy/postgres/Dockerfile" -t "$pg_image" "$REPO"' in text
    guard = 'grep -qxF "FROM postgres:16@$pg_digest AS patched" "$REPO/deploy/postgres/Dockerfile"'
    assert guard in text
    assert "pg_image=pg_image, pg_image_id=pg_image_id" in text
    assert "REFLEX_IMAGE=%s\\nREFLEX_PG_IMAGE=%s\\n" in text
    assert "docker pull" not in text and "PG16_DIGEST" not in text


def test_compose_db_uses_the_derived_image(compose):
    assert compose["services"]["db"]["image"] == "reflex-postgres:ci"


# ------------------------------------------------------------------- image


def _run(*argv: str, stdin: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", *argv], input=stdin, capture_output=True, text=True, timeout=timeout
    )


def test_image_has_no_gosu_runs_as_999_and_keeps_the_base_server(db_image):
    proc = _run(
        "run",
        "--rm",
        "--network",
        "none",
        "--entrypoint",
        "sh",
        db_image,
        "-c",
        "id -u; id -g; command -v gosu || echo no-gosu; "
        "dpkg-query -W -f '${Version}\\n' postgresql-16; echo \"$PG_VERSION\"",
    )
    assert proc.returncode == 0, proc.stderr
    uid, gid, gosu, installed, base = proc.stdout.splitlines()
    assert (uid, gid, gosu) == ("999", "999", "no-gosu")
    assert installed == base


def test_image_restates_the_base_configuration_in_one_filesystem_layer(db_image):
    """Same Env (minus GOSU_VERSION), entrypoint, cmd, volume, stop signal and port as the
    pinned base; the removed files exist in no layer (Trivy scans every layer)."""
    base = f"postgres@{lock_digest('postgres')}"
    if _run("image", "inspect", base).returncode != 0:
        assert _run("pull", "--quiet", base, timeout=600).returncode == 0
    fmt = "{{json .Config}}"
    ours = json.loads(_run("image", "inspect", "--format", fmt, db_image).stdout)
    theirs = json.loads(_run("image", "inspect", "--format", fmt, base).stdout)
    assert ours["Env"] == [e for e in theirs["Env"] if not e.startswith("GOSU_VERSION=")]
    for key in ("Entrypoint", "Cmd", "Volumes", "StopSignal", "ExposedPorts"):
        assert ours.get(key) == theirs.get(key), key
    assert ours["User"] == "999:999"
    history = _run("history", "--no-trunc", "--format", "{{.CreatedBy}}", db_image).stdout
    assert "COPY / / # buildkit" in history or "COPY --from=patched / /" in history
    assert "postgres:16" not in history  # no base layer underneath
    layers = json.loads(
        _run("image", "inspect", "--format", "{{json .RootFS.Layers}}", db_image).stdout
    )
    assert len(layers) <= 2  # the copied filesystem, plus the empty layer of the final check


def test_entrypoint_started_as_root_fails_closed(db_image):
    """The gosu branch is the only root path; without gosu it stops, never runs as root."""
    proc = _run(
        "run",
        "--rm",
        "--network",
        "none",
        "--user",
        "0:0",
        "-e",
        "POSTGRES_PASSWORD=x",
        "--tmpfs",
        "/var/lib/postgresql/data",
        db_image,
        timeout=120,
    )
    assert proc.returncode != 0
    assert "gosu" in proc.stderr


def _db_run_args(compose: dict) -> list[str]:
    """`docker run` options equivalent to the resolved compose.yaml db service."""
    db = compose["services"]["db"]
    args = ["--user", db["user"]]
    for g in db["group_add"]:
        args += ["--group-add", str(g)]
    if db["read_only"]:
        args.append("--read-only")
    for cap in db["cap_drop"]:
        args += ["--cap-drop", cap]
    for opt in db["security_opt"]:
        args += ["--security-opt", opt]
    for t in db["tmpfs"]:
        args += ["--tmpfs", t]
    args += ["--shm-size", str(db["shm_size"])]
    for key, value in db["environment"].items():
        args += ["-e", f"{key}={value}"]
    return args


def _seed_secrets(volume: str, image: str, gid: int, files: dict[str, str]) -> None:
    """Write secret files 0440 root:<gid> into a volume, as render-secrets.sh does on the Reflex host."""
    script = "set -eu; cd /s; " + "".join(
        f"cat > {name} <<'EOF'\n{value}\nEOF\nchown 0:{gid} {name}; chmod 0440 {name}; "
        for name, value in files.items()
    )
    proc = _run(
        "run",
        "--rm",
        "--network",
        "none",
        "--user",
        "0:0",
        "--entrypoint",
        "sh",
        "-v",
        f"{volume}:/s",
        image,
        "-c",
        script,
    )
    assert proc.returncode == 0, proc.stderr


def _wait_ready(name: str, ready_lines: int) -> None:
    """Wait until pg_isready answers and the log shows ``ready_lines`` server starts.

    A first start on an empty volume logs two (the init-time temporary server,
    then the final one); each restart adds one.
    """
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        logs = _run("logs", name)
        out = logs.stdout + logs.stderr
        if out.count("database system is ready to accept connections") >= ready_lines:
            ok = _run(
                "exec",
                name,
                "pg_isready",
                "-U",
                "postgres",
                "-d",
                "reflex",
                "-h",
                "/var/run/postgresql",
            )
            if ok.returncode == 0:
                return
        if _run("inspect", "-f", "{{.State.Running}}", name).stdout.strip() != "true":
            raise AssertionError(f"db is not running:\n{out[-3000:]}")
        time.sleep(1)
    raise AssertionError("db did not become ready")


@pytest.fixture
def reflex_image(docker_required) -> str:
    if _run("image", "inspect", REFLEX_IMAGE).returncode != 0:
        if os.environ.get("CI") == "true":
            pytest.fail(f"{REFLEX_IMAGE} not built")
        pytest.skip(f"{REFLEX_IMAGE} not built")
    return REFLEX_IMAGE


def test_db_service_initdb_migrate_and_restart_without_gosu(db_image, reflex_image, compose):
    tag = secrets.token_hex(4)
    net, data, dbsec, migsec = (f"reflex-e02-{k}-{tag}" for k in ("net", "data", "dbsec", "migsec"))
    name, migrate_name = f"reflex-e02-db-{tag}", f"reflex-e02-migrate-{tag}"
    su, owner = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    try:
        assert _run("network", "create", "--internal", net).returncode == 0
        for v in (data, dbsec, migsec):
            assert _run("volume", "create", v).returncode == 0
        _seed_secrets(dbsec, db_image, 10106, {"db_superuser_password": su})
        _seed_secrets(
            migsec,
            db_image,
            10105,
            {
                "db_superuser_password": su,
                "db_owner_password": owner,
                "db_app_scram_verifier": scram.verifier(secrets.token_urlsafe(24)),
            },
        )
        db_args = [
            "run",
            "-d",
            "--name",
            name,
            "--network",
            net,
            "--network-alias",
            "db",
            *_db_run_args(compose),
            "-v",
            f"{data}:/var/lib/postgresql/data",
            "-v",
            f"{dbsec}:/run/secrets:ro",
            db_image,
        ]
        assert (started := _run(*db_args)).returncode == 0, started.stderr
        _wait_ready(name, 2)
        logs = _run("logs", name)
        assert "gosu" not in logs.stdout + logs.stderr

        # reflex-migrate exactly as the migrate service runs it (user, secrets, image)
        mig = _run(
            "run",
            "--rm",
            "--name",
            migrate_name,
            "--network",
            net,
            "--user",
            compose["services"]["migrate"]["user"],
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--tmpfs",
            "/tmp:size=16m,mode=1777",
            "-e",
            "REFLEX_TEST_AGENT_NAME=reflex-test-01",
            *(arg for k, v in REQUIRED_SITE_ENV.items() for arg in ("-e", f"{k}={v}")),
            "-v",
            f"{migsec}:/run/secrets:ro",
            reflex_image,
            "reflex-migrate",
            timeout=300,
        )
        assert mig.returncode == 0, mig.stdout[-2000:] + mig.stderr[-2000:]

        # peer authentication on the socket inside db (the rotate-login path, 11.5)
        who = _run(
            "exec",
            "-i",
            name,
            "psql",
            "-X",
            "-At",
            "-h",
            "/var/run/postgresql",
            "-U",
            "postgres",
            "-d",
            "reflex",
            "-c",
            "select current_user, count(*), current_setting('ssl') from pg_roles "
            "where rolname like 'reflex_%'",
        )
        assert who.returncode == 0, who.stderr
        user, roles, ssl = who.stdout.strip().split("|")
        assert user == "postgres" and int(roles) >= 3
        assert ssl == "off"  # the removed snakeoil pair was never in use

        # restart on the initialised volume: no initdb, still no gosu
        assert _run("restart", name).returncode == 0
        _wait_ready(name, 3)
        health = _run(
            "exec",
            name,
            "pg_isready",
            "-U",
            "postgres",
            "-d",
            "reflex",
            "-h",
            "/var/run/postgresql",
        )
        assert health.returncode == 0, health.stdout
    finally:
        _run("rm", "-f", migrate_name, name)
        for v in (data, dbsec, migsec):
            _run("volume", "rm", "-f", v)
        _run("network", "rm", net)


def test_db_cannot_read_its_secret_without_group_add(db_image, compose):
    """Negative control: the 0440 root:10106 file is readable only through group_add."""
    tag = secrets.token_hex(4)
    dbsec, name = f"reflex-e02-dbsec-{tag}", f"reflex-e02-nogroup-{tag}"
    args = _db_run_args(compose)
    i = args.index("--group-add")
    del args[i : i + 2]
    try:
        assert _run("volume", "create", dbsec).returncode == 0
        _seed_secrets(dbsec, db_image, 10106, {"db_superuser_password": "x" * 24})
        proc = _run(
            "run",
            "--rm",
            "--name",
            name,
            "--network",
            "none",
            *args,
            "--tmpfs",
            "/var/lib/postgresql/data:uid=999,gid=999,mode=0700",
            "-v",
            f"{dbsec}:/run/secrets:ro",
            db_image,
            timeout=120,
        )
        assert proc.returncode != 0
        assert "Permission denied" in proc.stderr
    finally:
        _run("rm", "-f", name)
        _run("volume", "rm", "-f", dbsec)
