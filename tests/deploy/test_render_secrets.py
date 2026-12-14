"""render-secrets.sh against a fake Infisical CLI (spec 11.1-11.3; WP-11 done-check).

[REQ-OPS-006, REQ-SEC-007, REQ-SEC-008, REQ-CISO-024, REQ-CISO-012]

Each scenario runs the real ``deploy/reflex-host/render-secrets.sh`` (with the real
access block, ``validate-secrets.py`` and ``scram-verifier.py``) as root in a
throwaway container, with a fake ``infisical`` first on ``PATH`` that records
its argv and environment. Checks: owners, modes, the 11.2 allocation, that the
files Compose mounts (deploy/reflex-host/compose.yaml) are exactly the rendered ones and
readable by the consuming service's group, that every CLI call carried
``--domain https://vault.example.com`` and ``--projectId``, that the client
secret never reaches argv or a ``secrets get``, and that a failing fetch, a bad
value or a non-vault ``INFISICAL_API_URL`` aborts with nothing rendered.
All secret values are generated per test.
"""

from __future__ import annotations

import base64
import json
import re
import secrets
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import deploy_support
import pytest
from deploy_support import H2, ROOT, SERVICE_GIDS, SUPPORT

from reflex.crypto import scram

# Shared fixtures (deploy_support), bound here so pytest finds them.
base_image = deploy_support.base_image
compose = deploy_support.compose
docker_required = deploy_support.docker_required

pytestmark = [pytest.mark.wp11, pytest.mark.at("AT-021"), pytest.mark.at("AT-076")]

VAULT = "https://vault.example.com"
PROJECT_ID = "test-project-" + "0" * 8


def _key() -> str:
    return secrets.token_urlsafe(32)


def _ring() -> str:
    return f"v1;active=k2;k2={_key()};k1={_key()}"


def runtime_values() -> dict[tuple[str, str], str]:
    return {
        ("/reflex/runtime", "REFLEX_DB_PASSWORD"): secrets.token_urlsafe(30),
        ("/reflex/runtime", "REFLEX_SESSION_SECRET"): _key(),
        ("/reflex/runtime", "REFLEX_ROLLBACK_TOKEN_KEY"): _ring(),
        ("/reflex/runtime", "REFLEX_ABUSEIPDB_API_KEY"): "none",
        ("/reflex/runtime", "REFLEX_GREYNOISE_API_KEY"): "none",
        ("/reflex/intake", "REFLEX_INTAKE_HMAC_KEY"): _ring(),
        ("/reflex/engine", "REFLEX_DISPATCH_JWT_KEY"): _key(),
        ("/reflex/engine", "REFLEX_ENGINE_JWT_KEY"): _ring(),
        ("/reflex/telegram", "TELEGRAM_BOT_TOKEN"): "1000000001:" + secrets.token_urlsafe(27),
    }


def deploy_values() -> dict[tuple[str, str], str]:
    return {
        ("/reflex/migrate", "REFLEX_DB_SUPERUSER_PASSWORD"): secrets.token_urlsafe(30),
        ("/reflex/migrate", "REFLEX_DB_OWNER_PASSWORD"): secrets.token_urlsafe(30),
        ("/reflex/backup-restore", "REFLEX_BACKUP_AGE_PRIVATE_KEY"): "AGE-SECRET-KEY-1"
        + secrets.token_hex(29).upper(),
    }


def cred(url: str = VAULT) -> str:
    return (
        f"INFISICAL_API_URL={url}\nINFISICAL_PROJECT_ID={PROJECT_ID}\n"
        f"INFISICAL_UNIVERSAL_AUTH_CLIENT_ID=client-{secrets.token_hex(6)}\n"
        f"INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET=csecret-{secrets.token_hex(16)}\n"
    )


@dataclass
class Result:
    rcs: list[int]
    stdout: list[str]
    stderr: list[str]
    calls: list[dict]
    state: dict
    creds: dict[str, str] = field(default_factory=dict)

    def files(self) -> dict[str, dict]:
        return {k: v for k, v in self.state["secrets"].items() if v["type"] == "file"}

    def content(self, rel: str) -> str:
        return base64.b64decode(self.files()[rel]["content"]).decode()


def run_render(
    tmp_path: Path,
    base_image: str,
    invocations: list[str],
    *,
    values: dict[tuple[str, str], str],
    url: str = VAULT,
    waivers: list | None = None,
    pre: dict[str, str] | None = None,
) -> Result:
    scen, out = tmp_path / "scenario", tmp_path / "out"
    (scen / "cred").mkdir(parents=True)
    out.mkdir()
    creds = {}
    for ident in ("reflex-runtime", "reflex-deploy"):
        creds[ident] = cred(url)
        (scen / "cred" / f"{ident}.env").write_text(creds[ident], encoding="utf-8")
    for (path, name), value in values.items():
        d = scen / "values" / path.replace("/", "%")
        d.mkdir(parents=True, exist_ok=True)
        (d / name).write_text(value + "\n", encoding="utf-8")
    if waivers is not None:
        (scen / "waivers.json").write_text(json.dumps(waivers), encoding="utf-8")
    site = (ROOT / "deploy" / "site.env.example").read_text(encoding="utf-8")
    (scen / "site.env").write_text(re.sub(r"(?m)^REFLEX_VAULT_URL=.*$", f"REFLEX_VAULT_URL={VAULT}", site),
                                   encoding="utf-8")
    (scen / "reflex.env").write_text("REFLEX_TELEGRAM_BOT_ID=1000000001\n", encoding="utf-8")
    for rel, value in (pre or {}).items():
        p = scen / "pre" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(value, encoding="utf-8")
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "-v",
            f"{ROOT}:/repo:ro",
            "-v",
            f"{scen}:/scenario:ro",
            "-v",
            f"{SUPPORT}:/support:ro",
            "-v",
            f"{out}:/out",
            "-e",
            "PATH=/support/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            base_image,
            "bash",
            "/support/render-driver.sh",
            *invocations,
        ],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, f"driver failed: {proc.stderr[-2000:]}"
    rcs, stdout, stderr = [], [], []
    for n in range(1, len(invocations) + 1):
        if not (out / f"{n}.rc").exists():
            break
        rcs.append(int((out / f"{n}.rc").read_text()))
        stdout.append((out / f"{n}.stdout").read_text())
        stderr.append((out / f"{n}.stderr").read_text())
    calls = [json.loads(line) for line in (out / "calls.jsonl").read_text().splitlines() if line]
    state = json.loads((out / "state.json").read_text())
    return Result(rcs, stdout, stderr, calls, state, creds)


EXPECTED_RUNTIME = {
    "machine/db_app_password",
    "operator/db_app_password",
    "worker/db_app_password",
    "backup/db_app_password",
    "migrate/db_app_scram_verifier",
    "machine/intake_hmac_keyring",
    "machine/engine_jwt_keyring",
    "machine/rollback_token_keyring",
    "operator/session_secret",
    "worker/dispatch_jwt_key",
    "worker/rollback_token_keyring",
    "worker/telegram_bot_token",
    "worker/abuseipdb_api_key",
    "worker/greynoise_api_key",
}
EXPECTED_DEPLOY = {
    "db/db_superuser_password",
    "migrate/db_superuser_password",
    "migrate/db_owner_password",
}


def compose_secret_files(compose: dict) -> dict[str, tuple[str, set[int]]]:
    """Map each secrets file Compose mounts to (consuming service, gids that may read it)."""
    by_source = {name: spec["file"] for name, spec in compose["secrets"].items()}
    result = {}
    for svc, spec in compose["services"].items():
        gids = {int(spec["user"].split(":")[1])} | {int(g) for g in spec.get("group_add", [])}
        for s in spec.get("secrets", []):
            path = by_source[s["source"]]
            rel = path.removeprefix("/opt/reflex/secrets/")
            assert rel != path, f"{path} outside /opt/reflex/secrets"
            result[rel] = (svc, gids)
    return result


@pytest.fixture(scope="module")
def full(tmp_path_factory, base_image) -> tuple[Result, dict, dict]:
    rv, dv = runtime_values(), deploy_values()
    res = run_render(
        tmp_path_factory.mktemp("full"),
        base_image,
        ["deploy", "runtime"],
        values={**rv, **dv},
        waivers=[],
    )
    return res, rv, dv


def test_both_modes_succeed_and_print_names_only(full):
    res, rv, dv = full
    assert res.rcs == [0, 0], res.stderr
    assert "render-secrets: deploy rendered 3 files" in res.stdout[0]
    assert "render-secrets: runtime rendered 14 files" in res.stdout[1]
    printed = "".join(res.stdout + res.stderr)
    for value in list(rv.values()) + list(dv.values()):
        if value != "none":
            assert value not in printed


def test_allocation_owners_and_modes(full):
    res, _, _ = full
    files = res.files()
    assert set(files) == EXPECTED_RUNTIME | EXPECTED_DEPLOY
    for rel, meta in files.items():
        service = rel.split("/")[0]
        assert (meta["uid"], meta["gid"], meta["mode"]) == (0, SERVICE_GIDS[service], "0o440"), rel
    dirs = {k: v for k, v in res.state["secrets"].items() if v["type"] == "dir" and k != "."}
    assert set(dirs) == set(SERVICE_GIDS)
    for rel, meta in dirs.items():
        assert (meta["uid"], meta["gid"], meta["mode"]) == (0, 0, "0o750"), rel
    assert not [k for k in res.state["secrets"] if k.endswith(".new")]


def test_db_files_use_gid_10106_not_999(full):
    res, _, _ = full
    assert res.files()["db/db_superuser_password"]["gid"] == 10106


def test_compose_mounts_exactly_the_rendered_files_with_readable_groups(full, compose):
    res, _, _ = full
    mounts = compose_secret_files(compose)
    assert set(mounts) == set(res.files())
    for rel, (svc, gids) in mounts.items():
        assert res.files()[rel]["gid"] in gids, f"{svc} cannot read {rel}"


def test_values_rendered_verbatim_sentinel_empty_and_verifier_matches(full):
    res, rv, dv = full
    password = rv[("/reflex/runtime", "REFLEX_DB_PASSWORD")]
    for svc in ("machine", "operator", "worker", "backup"):
        assert res.content(f"{svc}/db_app_password") == password + "\n"
    assert res.content("worker/abuseipdb_api_key") == ""
    assert res.content("worker/greynoise_api_key") == ""
    assert res.content("worker/telegram_bot_token").strip() == rv[("/reflex/telegram", "TELEGRAM_BOT_TOKEN")]
    assert (
        res.content("machine/intake_hmac_keyring").strip()
        == rv[("/reflex/intake", "REFLEX_INTAKE_HMAC_KEY")]
    )
    verifier = res.content("migrate/db_app_scram_verifier").strip()
    assert scram.matches(password, verifier)
    assert password not in verifier
    assert (
        res.content("db/db_superuser_password").strip()
        == dv[("/reflex/migrate", "REFLEX_DB_SUPERUSER_PASSWORD")]
    )


def test_every_call_is_self_hosted_and_scoped(full):
    res, _, _ = full
    logins = [c for c in res.calls if c["argv"][:1] == ["login"]]
    gets = [c for c in res.calls if c["argv"][:2] == ["secrets", "get"]]
    assert len(logins) == 2 and len(gets) == 2 + 9
    assert len(res.calls) == len(logins) + len(gets)
    for c in res.calls:
        argv = c["argv"]
        assert argv[argv.index("--domain") + 1] == VAULT
        assert c["env"]["INFISICAL_API_URL"] == VAULT
        for value in res.creds.values():
            secret_line = [x for x in value.splitlines() if "CLIENT_SECRET" in x][0]
            assert secret_line.split("=", 1)[1] not in " ".join(argv)
    for c in gets:
        argv = c["argv"]
        assert argv[argv.index("--projectId") + 1] == PROJECT_ID
        assert argv[argv.index("--env") + 1] == "prod"
        assert c["has_token"] and not c["has_client_secret"]
        assert c["token"] not in " ".join(argv)
    for c in logins:
        assert c["has_client_secret"] and not c["has_token"]
        assert "--plain" in c["argv"] and "--method=universal-auth" in c["argv"]


def test_fetched_names_are_exactly_the_allocation(full):
    res, _, _ = full
    fetched = [
        (c["argv"][c["argv"].index("--path") + 1], c["argv"][2])
        for c in res.calls
        if c["argv"][:2] == ["secrets", "get"]
    ]
    assert set(fetched) == set(runtime_values()) | {
        ("/reflex/migrate", "REFLEX_DB_SUPERUSER_PASSWORD"),
        ("/reflex/migrate", "REFLEX_DB_OWNER_PASSWORD"),
    }
    assert len(fetched) == len(set(fetched))


def test_no_work_files_left_in_dev_shm(full):
    res, _, _ = full
    assert res.state["shm"] == []


def _assert_nothing_rendered(res: Result) -> None:
    assert res.files() == {}
    assert res.state["shm"] == []


def test_failing_fetch_aborts_with_nothing_rendered(tmp_path, base_image):
    values = runtime_values()
    del values[("/reflex/telegram", "TELEGRAM_BOT_TOKEN")]
    res = run_render(tmp_path, base_image, ["runtime"], values=values, waivers=[])
    assert res.rcs == [1]
    assert "get /reflex/telegram:TELEGRAM_BOT_TOKEN failed" in res.stderr[0]
    assert "not found" in res.stderr[0]  # the CLI's own error line is not swallowed
    _assert_nothing_rendered(res)


def test_failing_fetch_leaves_previous_files_untouched(tmp_path, base_image):
    values = runtime_values()
    del values[("/reflex/runtime", "REFLEX_GREYNOISE_API_KEY")]  # optional secrets must exist too
    pre = {"worker/greynoise_api_key": "previous\n"}
    res = run_render(tmp_path, base_image, ["runtime"], values=values, waivers=[], pre=pre)
    assert res.rcs == [1]
    assert set(res.files()) == {"worker/greynoise_api_key"}
    assert res.content("worker/greynoise_api_key") == "previous\n"


def test_non_vault_api_url_aborts_before_any_call(tmp_path, base_image):
    res = run_render(
        tmp_path,
        base_image,
        ["runtime"],
        values=runtime_values(),
        url="https://app.infisical.com",
        waivers=[],
    )
    assert res.rcs == [1]
    assert "refusing to log in" in res.stderr[0]
    assert res.calls == []
    _assert_nothing_rendered(res)


def test_failed_login_aborts(tmp_path, base_image):
    scen_marker = tmp_path / "scenario"
    scen_marker.mkdir()
    (scen_marker / "login-fails").write_text("", encoding="utf-8")
    res = run_render(tmp_path, base_image, ["deploy"], values=deploy_values(), waivers=[])
    assert res.rcs == [1]
    assert f"login to {VAULT} failed" in res.stderr[0]
    assert not [c for c in res.calls if c["argv"][:2] == ["secrets", "get"]]
    _assert_nothing_rendered(res)


@pytest.mark.parametrize(
    "name, bad",
    [
        ("REFLEX_INTAKE_HMAC_KEY", "v1;active=k3;k1=" + "A" * 43),  # active kid not listed
        ("REFLEX_ENGINE_JWT_KEY", "v1;active=k1;k1=short"),  # key too short
        ("REFLEX_DISPATCH_JWT_KEY", "v1;active=k1;k1=" + "A" * 43),  # a ring where one key belongs
        ("TELEGRAM_BOT_TOKEN", "1234567890:" + "A" * 35),  # another bot's token
    ],
)
def test_invalid_value_aborts_with_nothing_rendered(tmp_path, base_image, name, bad):
    values = runtime_values()
    key = next(k for k in values if k[1] == name)
    values[key] = bad
    res = run_render(tmp_path, base_image, ["runtime"], values=values, waivers=[])
    assert res.rcs == [1]
    assert f"validate-secrets: {name}" in res.stderr[0]
    assert bad not in res.stderr[0]
    _assert_nothing_rendered(res)


def test_enrichment_key_refused_while_its_waiver_is_present(tmp_path, base_image):
    values = runtime_values()
    values[("/reflex/runtime", "REFLEX_ABUSEIPDB_API_KEY")] = secrets.token_hex(40)
    waivers = [
        {
            "tool": "qa-real-service",
            "id": "INT-010",
            "reason": "mocks only",
            "expires": "2027-06-01",
            "signed_off_by": "the operator",
            "signed_off_on": "2026-12-14",
        }
    ]
    res = run_render(tmp_path, base_image, ["runtime"], values=values, waivers=waivers)
    assert res.rcs == [1]
    assert "INT-010" in res.stderr[0]
    _assert_nothing_rendered(res)


def test_enrichment_key_rendered_when_no_waiver(tmp_path, base_image):
    values = runtime_values()
    key = secrets.token_hex(40)
    values[("/reflex/runtime", "REFLEX_GREYNOISE_API_KEY")] = key
    res = run_render(tmp_path, base_image, ["runtime"], values=values, waivers=[])
    assert res.rcs == [0], res.stderr
    assert res.content("worker/greynoise_api_key").strip() == key
    assert res.content("worker/abuseipdb_api_key") == ""


def test_restore_key_mode(tmp_path, base_image):
    dv = deploy_values()
    res = run_render(tmp_path, base_image, ["restore-key /dev/shm/rt"], values=dv, waivers=[])
    assert res.rcs == [0], res.stderr
    meta = res.state["restore"]["age.key"]
    assert (meta["uid"], meta["mode"]) == (0, "0o400")
    assert (
        base64.b64decode(meta["content"]).decode().strip()
        == dv[("/reflex/backup-restore", "REFLEX_BACKUP_AGE_PRIVATE_KEY")]
    )
    assert res.files() == {}
    assert res.state["shm"] == ["rt"]
    gets = [c for c in res.calls if c["argv"][:2] == ["secrets", "get"]]
    assert [c["argv"][2] for c in gets] == ["REFLEX_BACKUP_AGE_PRIVATE_KEY"]


def test_restore_key_refuses_a_destination_outside_dev_shm(tmp_path, base_image):
    res = run_render(
        tmp_path, base_image, ["restore-key /tmp/rt"], values=deploy_values(), waivers=[]
    )
    assert res.rcs == [64]
    assert res.calls == []


def test_unknown_mode_is_a_usage_error(tmp_path, base_image):
    res = run_render(tmp_path, base_image, ["export"], values={}, waivers=[])
    assert res.rcs == [64]
    assert res.calls == []


def test_script_text_follows_spec_11_3():
    text = (H2 / "render-secrets.sh").read_text(encoding="utf-8")
    assert "set -euo pipefail" in text and "umask 077" in text
    assert re.search(r"^\. /opt/reflex/bin/infisical-access\.sh", text, re.M)
    assert "mktemp -d /dev/shm/reflex-render." in text
    assert "trap cleanup EXIT" in text
    assert not re.search(r"\(\s*infisical_(get|login)", text)  # no subshell: a failure aborts
