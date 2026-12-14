"""Boot unit, reflex-wait-mesh.sh, reflex-compose-up.sh and deploy.sh guards (spec 1.7, 11.4).

[REQ-OPS-011, REQ-OPS-001, REQ-CISO-029]

The scripts run unmodified as root in a throwaway container with fake ``ip``,
``docker``, ``git`` and ``systemctl`` first on ``PATH`` (each records its argv).
Supports AT-063 (the live boot test at WP-24).
"""

from __future__ import annotations

import json
import re
import secrets
import subprocess
from pathlib import Path

import deploy_support
import pytest
from deploy_support import H2, ROOT

# Shared fixtures (deploy_support), bound here so pytest finds them.
base_image = deploy_support.base_image
docker_required = deploy_support.docker_required

pytestmark = [pytest.mark.wp11, pytest.mark.at("AT-063")]

RECORDER = r"""#!/bin/bash
printf '%s\n' "$(basename "$0") $*" >> /state/calls
"""
FAKE_IP = (
    RECORDER
    + r"""
if [ -f /state/mesh-up ]; then
  echo "5: wt0    inet 100.64.0.10/16 brd 100.127.255.255 scope global wt0"
else
  echo 'Device "wt0" does not exist.' >&2; exit 1
fi
"""
)
FAKE_DOCKER = (
    RECORDER
    + r"""
if [ "$1 $2" = "image inspect" ]; then
  ref="${*: -1}"
  for f in "/state/image-id.${ref%%:*}" /state/image-id; do
    if [ -f "$f" ]; then cat "$f"; exit 0; fi
  done
  echo "Error: No such image" >&2; exit 1
fi
if [ "$1" = build ]; then echo "fake docker: build refused in tests" >&2; exit 42; fi
exit 0
"""
)
FAKE_GIT = (
    RECORDER
    + r"""
case "$*" in
  *"status --porcelain"*) cat /state/git-status 2>/dev/null || true ;;
  *"rev-parse HEAD"*) cat /state/git-head ;;
esac
"""
)


def fake_recipient() -> str:
    return "age1" + "".join(secrets.choice("023456789acdefghjklmnpqrstuvwxyz") for _ in range(58))


def write_site(site: Path, recipient: str | None = None) -> None:
    """The site directory deploy.sh reads (/etc/reflex): site.env, reflex.env, watchdog.env, recipient."""
    site.mkdir(exist_ok=True)
    (site / "site.env").write_text("REFLEX_MESH_IP=100.64.0.10\nREFLEX_MESH_IF=wt0\n"
                                   "REFLEX_CSF_HOOK=/etc/csf/csfpost.sh\n")
    for name in ("reflex.env", "watchdog.env"):
        (site / name).write_text((H2 / f"{name}.example").read_text())
    (site / "backup-age-recipient.txt").write_text(
        recipient if recipient is not None else fake_recipient() + "\n")


def run(
    tmp_path: Path,
    image: str,
    command: str,
    *,
    files: dict[str, str] | None = None,
    state: dict[str, str] | None = None,
    user: str | None = None,
    repo: Path = ROOT,
    recipient: str | None = None,
) -> tuple[int, str, list[str]]:
    fake, st, opt = tmp_path / "fake", tmp_path / "state", tmp_path / "opt"
    for d in (fake, st, opt):
        d.mkdir(exist_ok=True)
    write_site(tmp_path / "site", recipient)
    for name, body in (
        ("ip", FAKE_IP),
        ("docker", FAKE_DOCKER),
        ("git", FAKE_GIT),
        ("systemctl", RECORDER),
    ):
        (fake / name).write_text(body)
        (fake / name).chmod(0o755)
    for name, body in (state or {}).items():
        (st / name).write_text(body)
    for name, body in (files or {}).items():
        (opt / name).write_text(body)
    (st / "calls").write_text("")
    st.chmod(0o777)
    (st / "calls").chmod(0o666)
    args = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "-v",
        f"{repo}:/repo:ro",
        "-v",
        f"{fake}:/fake:ro",
        "-v",
        f"{st}:/state",
        "-v",
        f"{opt}:/opt/reflex",
        "-v",
        f"{tmp_path / 'site'}:/etc/reflex:ro",
        "-e",
        "PATH=/fake:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ]
    if user:
        args += ["--user", user]
    proc = subprocess.run(
        [*args, image, "bash", "-c", command], capture_output=True, text=True, timeout=180
    )
    calls = [c for c in (st / "calls").read_text().splitlines() if c]
    return proc.returncode, proc.stderr, calls


# ------------------------------------------------------------ wait-mesh


def test_wait_mesh_returns_at_once_when_the_address_is_up(tmp_path, base_image):
    rc, _, calls = run(
        tmp_path,
        base_image,
        "/repo/deploy/reflex-host/reflex-wait-mesh.sh 100.64.0.10 wt0 120",
        state={"mesh-up": ""},
    )
    assert rc == 0
    assert calls == ["ip -4 -o addr show dev wt0"]


def test_wait_mesh_times_out_with_the_spec_message(tmp_path, base_image):
    rc, err, calls = run(
        tmp_path, base_image, "/repo/deploy/reflex-host/reflex-wait-mesh.sh 100.64.0.10 wt0 2"
    )
    assert rc == 1
    assert "mesh IP not on wt0 after 2 s" in err
    assert len(calls) == 3  # t=0, 1, 2


def test_wait_mesh_refuses_bad_arguments(tmp_path, base_image):
    rc, _, _ = run(tmp_path, base_image, "/repo/deploy/reflex-host/reflex-wait-mesh.sh 'x;y' wt0 5")
    assert rc == 64


# ------------------------------------------------------------ compose-up

IMAGE_ID = "sha256:" + "ab" * 32
PG_IMAGE_ID = "sha256:" + "ef" * 32
# Per-tag image IDs for the fake `docker image inspect` (erratum E-02: two own images).
IDS = {"image-id.reflex": IMAGE_ID, "image-id.reflex-postgres": PG_IMAGE_ID}


def _lock(
    image: str = "reflex:0.1.0-0123456789ab",
    image_id: str = IMAGE_ID,
    pg_image: str = "reflex-postgres:16-0123456789ab",
    pg_image_id: str = PG_IMAGE_ID,
) -> str:
    return json.dumps(
        {"image": image, "image_id": image_id, "pg_image": pg_image, "pg_image_id": pg_image_id}
    )


FILES = {
    "image.env": "REFLEX_IMAGE=reflex:0.1.0-0123456789ab\n"
    "REFLEX_PG_IMAGE=reflex-postgres:16-0123456789ab\n",
    "image-lock.json": _lock(),
    "compose.yaml": "name: reflex\n",
}


def test_compose_up_starts_when_the_image_id_matches(tmp_path, base_image):
    rc, err, calls = run(
        tmp_path,
        base_image,
        "/repo/deploy/reflex-host/reflex-compose-up.sh",
        files=FILES,
        state=IDS,
    )
    assert rc == 0, err
    inspected = [c for c in calls if c.startswith("docker image inspect")]
    assert [c.rsplit(" ", 1)[1] for c in inspected] == [
        "reflex:0.1.0-0123456789ab",
        "reflex-postgres:16-0123456789ab",
    ]
    assert calls[-1] == (
        "docker compose -p reflex -f /opt/reflex/compose.yaml --env-file "
        "/opt/reflex/image.env up -d --wait --wait-timeout 120"
    )


@pytest.mark.parametrize("swapped", ["image-id.reflex", "image-id.reflex-postgres"])
def test_compose_up_refuses_a_different_image_id(tmp_path, base_image, swapped):
    rc, err, calls = run(
        tmp_path,
        base_image,
        "/repo/deploy/reflex-host/reflex-compose-up.sh",
        files=FILES,
        state={**IDS, swapped: "sha256:" + "cd" * 32},
    )
    assert rc == 1
    assert "refusing to start" in err
    assert not any(c.startswith("docker compose") for c in calls)


@pytest.mark.parametrize(
    "files, why",
    [
        ({**FILES, "image-lock.json": _lock(image="reflex:other")}, "check failed"),
        ({**FILES, "image-lock.json": _lock(image_id="latest")}, "check failed"),
        ({**FILES, "image.env": "REFLEX_IMAGE=evil/image:1\n"}, "not a local reflex tag"),
        ({**FILES, "image-lock.json": _lock(pg_image="reflex-postgres:other")}, "check failed"),
        ({**FILES, "image-lock.json": _lock(pg_image_id="latest")}, "check failed"),
        (
            {**FILES, "image.env": "REFLEX_IMAGE=reflex:0.1.0-0123456789ab\n"},
            "not a local reflex-postgres tag",
        ),
        (
            {
                **FILES,
                "image.env": "REFLEX_IMAGE=reflex:0.1.0-0123456789ab\n"
                "REFLEX_PG_IMAGE=postgres:16\n",
            },
            "not a local reflex-postgres tag",
        ),
        ({k: v for k, v in FILES.items() if k != "image-lock.json"}, "missing"),
    ],
)
def test_compose_up_refuses_bad_lock_inputs(tmp_path, base_image, files, why):
    rc, err, calls = run(
        tmp_path,
        base_image,
        "/repo/deploy/reflex-host/reflex-compose-up.sh",
        files=files,
        state=IDS,
    )
    assert rc == 1 and why in err
    assert not any(c.startswith("docker compose") for c in calls)


def test_compose_up_refuses_when_the_image_is_absent(tmp_path, base_image):
    rc, err, _ = run(tmp_path, base_image, "/repo/deploy/reflex-host/reflex-compose-up.sh", files=FILES)
    assert rc == 1 and "not present locally" in err


# ------------------------------------------------------------ unit file


def test_unit_reads_the_site_file():
    text = (H2 / "reflex-compose.service").read_text(encoding="utf-8")
    assert "EnvironmentFile=/etc/reflex/site.env" in text.splitlines()


def test_unit_order_and_targets():
    text = (H2 / "reflex-compose.service").read_text(encoding="utf-8")
    pre = [ln for ln in text.splitlines() if ln.startswith("ExecStartPre=")]
    assert pre == [
        "ExecStartPre=/usr/local/sbin/reflex-wait-mesh.sh ${REFLEX_MESH_IP} ${REFLEX_MESH_IF} 120",
        "ExecStartPre=/usr/local/sbin/reflex-netfilter.sh apply",
    ]
    assert "ExecStart=/usr/local/sbin/reflex-compose-up.sh" in text
    assert "Requires=docker.service" in text and "WantedBy=multi-user.target" in text


# ------------------------------------------------------------ deploy.sh guards

COMMIT = secrets.token_hex(20)


def test_deploy_refuses_a_short_commit(tmp_path, base_image):
    rc, err, calls = run(tmp_path, base_image, "/repo/deploy/reflex-host/deploy.sh abc123")
    assert rc == 64 and "40-hex" in err and calls == []


def test_deploy_refuses_non_root(tmp_path, base_image):
    rc, err, calls = run(
        tmp_path, base_image, f"/repo/deploy/reflex-host/deploy.sh {COMMIT}", user="1000:1000"
    )
    assert rc == 1 and "must run as root" in err and calls == []


def test_deploy_refuses_a_dirty_checkout(tmp_path, base_image):
    rc, err, calls = run(
        tmp_path,
        base_image,
        f"/repo/deploy/reflex-host/deploy.sh {COMMIT}",
        state={"git-status": " M deploy/reflex-host/compose.yaml\n", "git-head": COMMIT},
    )
    assert rc == 1 and "not clean" in err
    assert not any(c.startswith(("docker", "systemctl")) for c in calls)


def test_deploy_refuses_another_head(tmp_path, base_image):
    rc, err, calls = run(
        tmp_path, base_image, f"/repo/deploy/reflex-host/deploy.sh {COMMIT}", state={"git-head": "f" * 40}
    )
    assert rc == 1 and "expected" in err
    assert not any(c.startswith(("docker", "systemctl")) for c in calls)


def _copy_repo(tmp_path: Path) -> Path:
    """A minimal checkout copy."""
    repo = tmp_path / "repo"
    (repo / "deploy").mkdir(parents=True)
    for sub in ("reflex-host", "postgres"):
        subprocess.run(
            ["cp", "-R", str(ROOT / "deploy" / sub), str(repo / "deploy" / sub)], check=True
        )
    subprocess.run(["cp", str(ROOT / "pyproject.toml"), str(repo)], check=True)
    return repo


def test_deploy_age_recipient_gate(tmp_path, base_image):
    """Step 1 refuses to build unless the site backup-age-recipient.txt holds exactly one age1 line."""
    one = fake_recipient()
    cases = (
        ((H2 / "backup-age-recipient.txt.example").read_text(), False),  # the shipped placeholder
        ("# no recipient yet\n", False),
        ("# comment\n" + one + "\n", True),
        (one + "\n" + one + "\n", False),
        (one + "\nstray\n", False),
    )
    for recipient, reaches_build in cases:
        case = tmp_path / secrets.token_hex(4)
        case.mkdir()
        repo = _copy_repo(case)
        rc, err, calls = run(
            case,
            base_image,
            f"/repo/deploy/reflex-host/deploy.sh {COMMIT}",
            state={"git-head": COMMIT},
            repo=repo,
            recipient=recipient,
        )
        if reaches_build:
            assert rc == 42, err  # the fake docker refuses the build: step 2 was reached
            assert any(
                c.startswith(
                    "docker build -f /repo/deploy/docker/Dockerfile -t reflex:0.1.0-" + COMMIT[:12]
                )
                for c in calls
            ), calls
        else:
            assert rc == 1 and "exactly one age1 recipient" in err, err
            assert not any(c.startswith("docker") for c in calls)


def test_deploy_refuses_a_postgres_dockerfile_off_the_locked_digest(tmp_path, base_image):
    """Step 2 builds reflex-postgres only FROM the postgres:16 digest in image-lock.json (E-02)."""
    repo = _copy_repo(tmp_path)
    dockerfile = repo / "deploy" / "postgres" / "Dockerfile"
    text = dockerfile.read_text()
    dockerfile.write_text(
        re.sub(
            r"^FROM postgres:16@sha256:[0-9a-f]{64} AS patched$",
            "FROM postgres:16@sha256:" + "0" * 64 + " AS patched",
            text,
            flags=re.M,
        )
    )
    rc, err, calls = run(
        tmp_path,
        base_image,
        f"/repo/deploy/reflex-host/deploy.sh {COMMIT}",
        state={"git-head": COMMIT},
        repo=repo,
    )
    assert rc == 1 and "deploy/postgres/Dockerfile is not FROM postgres:16@" in err, err
    assert not any(c.startswith("docker build") for c in calls)
