"""deploy/docker/Dockerfile runtime stage (spec 2.4) [REQ-CISO-029, REQ-SEC-010, REQ-OPS-004].

Static checks always run. The image checks run against ``reflex:ci`` (built by
the WP-11 done-check and by CI as ``docker build -f deploy/docker/Dockerfile -t
reflex:ci .``); without that image they skip locally and fail in CI.
"""

from __future__ import annotations

import os
import re
import subprocess

import deploy_support
import pytest
from deploy_support import DEPLOY, lock_digest

# Shared fixtures (deploy_support), bound here so pytest finds them.
docker_required = deploy_support.docker_required

pytestmark = [pytest.mark.wp11, pytest.mark.at("AT-023")]

DOCKERFILE = DEPLOY / "docker" / "Dockerfile"
IMAGE = os.environ.get("REFLEX_TEST_IMAGE", "reflex:ci")


def stages() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    current = None
    for line in DOCKERFILE.read_text(encoding="utf-8").splitlines():
        m = re.match(r"FROM\s+(\S+)\s+AS\s+(\S+)", line)
        if m:
            current = m.group(2)
            out[current] = [line]
        elif current:
            out[current].append(line)
    return out


def test_every_stage_uses_the_pinned_base_and_ends_unprivileged():
    base = f"python:3.12-slim-trixie@{lock_digest('python')}"
    st = stages()
    assert list(st) == ["build", "pgdg-key", "runtime"]
    for name, lines in st.items():
        assert lines[0].split()[1] == base, name
        users = [ln for ln in lines if ln.startswith("USER ")]
        assert users and users[-1] == "USER 10001", name  # trivy DS-0002


def test_runtime_stage_contents():
    text = "\n".join(stages()["runtime"])
    assert "postgresql-client-16=${PG_CLIENT_VERSION}" in text
    assert "age=${AGE_VERSION}" in text
    assert re.search(r"ARG PG_CLIENT_VERSION=16\.\d+-\d+\.pgdg13\+\d+", text)
    assert re.search(r"ARG AGE_VERSION=\S+", text)
    assert "--no-install-recommends" in text
    for src, dst in (
        ("migrations", "/app/migrations"),
        ("seeds", "/app/seeds"),
        ("schemas", "/app/schemas"),
    ):
        assert f"COPY {src} {dst}" in text
    # The backup recipient is site config, mounted read-only by compose.yaml, never baked in.
    assert "backup-age-recipient" not in text
    assert "COPY --from=build /opt/venv /opt/venv" in text
    assert "useradd --system --uid 10001" in text and "/usr/sbin/nologin" in text
    assert "PYTHONDONTWRITEBYTECODE=1" in text and "PYTHONUNBUFFERED=1" in text
    full = DOCKERFILE.read_text(encoding="utf-8")
    assert not re.search(r"^\s*ENTRYPOINT\b", full, re.M)
    assert not re.search(r"\b(curl|wget|gcc|build-essential)\b", text)


def test_pgdg_key_fingerprint_is_pinned_and_checked():
    text = "\n".join(stages()["pgdg-key"])
    assert "ARG PGDG_FINGERPRINT=B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8" in text
    assert '[ "$fprs" = "$PGDG_FINGERPRINT" ]' in text
    assert (
        (DEPLOY / "docker" / "pgdg-ACCC4CF8.asc")
        .read_text()
        .startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    )


@pytest.fixture(scope="module")
def image(docker_required) -> str:
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode != 0:
        if os.environ.get("CI") == "true":
            pytest.fail(
                f"{IMAGE} not built (docker build -f deploy/docker/Dockerfile -t {IMAGE} .)"
            )
        pytest.skip(f"{IMAGE} not built")
    return IMAGE


def in_image(image: str, script: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            image,
            "sh",
            "-c",
            script,
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_image_runs_as_10001_with_the_tools(image):
    proc = in_image(
        image,
        "id -u; id -g; pg_dump --version; age --version; "
        "for c in reflex reflex-worker reflex-backup reflex-migrate uvicorn; "
        "do command -v $c; done; "
        "for c in curl gcc; do command -v $c || true; done",
    )
    assert proc.returncode == 0, proc.stderr
    lines = proc.stdout.splitlines()
    assert lines[:2] == ["10001", "10001"]
    assert lines[2].startswith("pg_dump (PostgreSQL) 16.")
    assert re.fullmatch(r"v?1\.\d+\.\d+", lines[3])
    assert [ln.rsplit("/", 1)[1] for ln in lines[4:9]] == [
        "reflex",
        "reflex-worker",
        "reflex-backup",
        "reflex-migrate",
        "uvicorn",
    ]
    assert lines[9:] == []  # no curl, no gcc


def test_image_resolves_migrations_seeds_schemas_and_recipient(image):
    proc = in_image(
        image,
        "python -I -c '"
        "from reflex.migrate.main import resolve_paths; p = resolve_paths(); "
        "print(p.migrations, p.seeds); "
        "from reflex.ledger.events import schema_path; print(schema_path()); "
        "from reflex.config import load_runtime_paths; "
        "print(load_runtime_paths({}).backup_recipient_file)'; "
        "test -f /app/seeds/critical-infra.json && test -f /app/migrations/bootstrap.sql "
        "&& test ! -w /app/migrations && echo ok",
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines() == [
        "/app/migrations /app/seeds",
        "/app/schemas/ledger-events.json",
        "/app/backup-age-recipient.txt",
        "ok",
    ]


def test_image_healthcheck_module_and_templates_present(image):
    proc = in_image(
        image,
        "python -I -m reflex.ops.healthcheck heartbeat --file /nonexistent "
        "--max-age 30; echo rc=$?; python -I -c 'import reflex.web.operator_app'",
    )
    assert "rc=1" in proc.stdout, proc.stderr
    assert proc.returncode == 0, proc.stderr


# Named-volume mount points (Reflex host leakcanary run, 2026-12-14): an empty named volume takes the
# owner of the image directory it is first mounted on; without one Docker makes it root 0755
# and reflex-backup (uid 10001) fails with EACCES writing /status/.backup-status.*.
VOLUME_MOUNT_POINTS = {
    "/status": "0755",
    "/var/lib/reflex-backup-status": "0755",
    "/backups": "0700",
}


NAMED_MOUNT = re.compile(r"^\s+- ([A-Za-z][\w.-]*):(/[^:\s]+)", re.M)


def named_volume_targets(compose_file) -> set[str]:
    """Targets of the app services' named-volume mounts (``- <name>:<path>``; a bind source
    starts with ``/`` or ``$``). The db service's pgdata belongs to the postgres image."""
    text = compose_file.read_text(encoding="utf-8")
    return {
        target
        for _name, target in NAMED_MOUNT.findall(text)
        if target != "/var/lib/postgresql/data"
    }


def test_runtime_stage_creates_every_named_volume_mount_point_for_10001():
    text = "\n".join(stages()["runtime"])
    created = {}
    for m in re.finditer(r"install -d -o 10001 -g 10001 -m (\d{4}) ([^;\\\n]+)", text):
        for path in m.group(2).split():
            created[path] = m.group(1)
    assert created == VOLUME_MOUNT_POINTS
    for compose_file in (
        DEPLOY / "reflex-host" / "compose.yaml",
        DEPLOY / "scratch" / "compose.scratch.yaml",
    ):
        if not compose_file.exists():  # deploy/scratch is not part of every checkout
            continue
        targets = named_volume_targets(compose_file)
        assert targets, compose_file
        assert targets <= set(created), (compose_file, targets - set(created))


def test_image_mount_points_are_owned_by_10001(image):
    proc = in_image(image, "stat -c '%n %u:%g %a' " + " ".join(VOLUME_MOUNT_POINTS))
    assert proc.returncode == 0, proc.stderr
    got = {ln.split()[0]: ln.split()[1:] for ln in proc.stdout.splitlines()}
    for path, mode in VOLUME_MOUNT_POINTS.items():
        assert got[path] == ["10001:10001", mode.lstrip("0")], path


def test_a_fresh_named_volume_on_status_is_writable_by_the_service_user(image):
    """The write_status path of reflex-backup, on a new (anonymous) volume as compose makes it."""
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--user",
            "10001:10104",
            "-v",
            "/status",
            image,
            "python",
            "-I",
            "-c",
            "import pathlib, tempfile; from reflex.backup.main import write_status;"
            " write_status(pathlib.Path('/status'), {}); print(sorted(p.name for p in"
            " pathlib.Path('/status').iterdir()))",
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "['backup-status.json']"
