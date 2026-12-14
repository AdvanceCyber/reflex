"""Shared constants and helpers for the Reflex host deployment-artefact tests (spec 1.3, 1.7, 11.1-11.4).

The shell artefacts run as root on the Reflex host with GNU coreutils, ``/dev/shm`` and
numeric service gids. Tests that execute them therefore run them inside a
throwaway container of the production Python base image (digest from
``deploy/reflex-host/image-lock.json``): its root filesystem is the "temporary root"
that the scripts render into, so the scripts run unmodified with their real
paths. Tests that execute them skip when Docker is unavailable locally and
fail in CI (CI=true).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"
H2 = DEPLOY / "reflex-host"
SUPPORT = Path(__file__).resolve().parent / "support"
IMAGE_LOCK = H2 / "image-lock.json"

# Spec 1.2 / 11.2: the service gids that own rendered secret files.
SERVICE_GIDS = {
    "machine": 10101,
    "operator": 10102,
    "worker": 10103,
    "backup": 10104,
    "migrate": 10105,
    "db": 10106,
}


def lock_digest(name: str) -> str:
    lock = json.loads(IMAGE_LOCK.read_text(encoding="utf-8"))
    digest = lock["digests"][name]["digest"]
    assert digest.startswith("sha256:") and len(digest) == 71
    return digest


def python_base_image() -> str:
    return f"python@{lock_digest('python')}"


def postgres_image() -> str:
    return f"postgres@{lock_digest('postgres')}"


def docker_ok() -> bool:
    """True when the docker CLI works (daemon reachable)."""
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def write_image_env(tmp_dir: Path) -> Path:
    """Test values for the variables deploy.sh writes into /opt/reflex/image.env."""
    path = tmp_dir / "image.env"
    path.write_text(
        "REFLEX_IMAGE=reflex:ci\nREFLEX_PG_IMAGE=reflex-postgres:ci\nREFLEX_MESH_IP=100.64.0.10\n",
        encoding="utf-8",
    )
    return path


def compose_config(tmp_dir: Path) -> dict:
    """``docker compose config --format json`` of deploy/reflex-host/compose.yaml with test values.

    The image variables come from a test env file; the services' ``env_file``
    (/opt/reflex/reflex.env, absent off the Reflex host) is not resolved.
    """
    proc = subprocess.run(
        [
            "docker",
            "compose",
            "-f",
            str(H2 / "compose.yaml"),
            "--env-file",
            str(write_image_env(tmp_dir)),
            "config",
            "--no-env-resolution",
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return json.loads(proc.stdout)


# ------------------------------------------------------------------ fixtures
# Defined here (not in a conftest.py, which would shadow tests/conftest.py for
# modules that `from conftest import ...`) and imported by each test module.


@pytest.fixture(scope="session")
def docker_required() -> None:
    """Skip without a working Docker locally; in CI (CI=true) a missing Docker fails."""
    if docker_ok():
        return
    if os.environ.get("CI") == "true":
        pytest.fail("docker is required for the WP-11 deploy tests in CI")
    pytest.skip("docker not available")


@pytest.fixture(scope="session")
def base_image(docker_required: None) -> str:
    """The production Python base image, pulled once per session."""
    ref = python_base_image()
    present = subprocess.run(["docker", "image", "inspect", ref], capture_output=True)
    if present.returncode != 0:
        subprocess.run(
            ["docker", "pull", "--quiet", ref], check=True, capture_output=True, timeout=600
        )
    return ref


# The derived db image of erratum E-02, built by the WP-11 done-check and by CI as
# ``docker build -f deploy/postgres/Dockerfile -t reflex-postgres:ci .``.
DB_IMAGE = os.environ.get("REFLEX_TEST_PG_IMAGE", "reflex-postgres:ci")


@pytest.fixture(scope="session")
def db_image(docker_required: None) -> str:
    """The derived production db image; skips locally when not built, fails in CI."""
    if subprocess.run(["docker", "image", "inspect", DB_IMAGE], capture_output=True).returncode:
        if os.environ.get("CI") == "true":
            pytest.fail(
                f"{DB_IMAGE} not built (docker build -f deploy/postgres/Dockerfile -t {DB_IMAGE} .)"
            )
        pytest.skip(f"{DB_IMAGE} not built")
    return DB_IMAGE


@pytest.fixture(scope="session")
def compose(docker_required: None, tmp_path_factory: pytest.TempPathFactory) -> dict:
    """The resolved deploy/reflex-host/compose.yaml (test image values)."""
    return compose_config(tmp_path_factory.mktemp("compose"))
