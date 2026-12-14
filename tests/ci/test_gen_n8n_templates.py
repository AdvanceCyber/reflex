"""The committed n8n templates are exactly what scripts/ci/gen-n8n-templates.py writes.

Spec 7.3, 7.3.1, 7.4 [REQ-N8N-001..010]. The generator is the single source of the two
``*.template.json`` files; these tests fail on any hand edit or drift, check that two
runs give the same bytes, and pin the 7.4 rollback differences.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [pytest.mark.wp18]

ROOT = Path(__file__).resolve().parents[2]
GEN = ROOT / "scripts" / "ci" / "gen-n8n-templates.py"
WORKFLOWS = ROOT / "n8n" / "workflows"
NAMES = ("reflex-p1-act.template.json", "reflex-p1-rollback.template.json")


def _gen():
    spec = importlib.util.spec_from_file_location("gen_n8n_templates", GEN)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _no_ids(obj):
    """Parameters without assignment IDs (UUIDv5 per workflow, not behaviour)."""
    if isinstance(obj, dict):
        return {k: _no_ids(v) for k, v in obj.items() if k != "id"}
    if isinstance(obj, list):
        return [_no_ids(v) for v in obj]
    return obj


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", str(GEN), *args], capture_output=True,
                          text=True, check=False, timeout=60)


def test_regeneration_is_byte_identical_to_the_committed_files(tmp_path):
    proc = _run("--out", str(tmp_path))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    for name in NAMES:
        assert (tmp_path / name).read_bytes() == (WORKFLOWS / name).read_bytes(), name


def test_two_runs_give_the_same_bytes(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    assert _run("--out", str(a)).returncode == 0
    assert _run("--out", str(b)).returncode == 0
    for name in NAMES:
        assert (a / name).read_bytes() == (b / name).read_bytes()


def test_check_mode_passes_on_the_repo_and_fails_on_drift(tmp_path):
    ok = _run("--check")
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert _run("--out", str(tmp_path)).returncode == 0
    path = tmp_path / NAMES[0]
    path.write_text(path.read_text(encoding="utf-8").replace("reflex-engine-claim",
                                                             "reflex-engine-clam"),
                    encoding="utf-8")
    drift = _run("--check", "--out", str(tmp_path))
    assert drift.returncode == 1
    assert f"{NAMES[0]} differs" in drift.stdout
    missing = tmp_path / NAMES[1]
    missing.unlink()
    assert _run("--check", "--out", str(tmp_path)).returncode == 1


def test_missing_output_directory_is_refused(tmp_path):
    proc = _run("--out", str(tmp_path / "absent"))
    assert proc.returncode == 2


def test_rollback_differs_from_act_only_in_the_7_4_items():
    gen = _gen()
    act, rb = gen.build("act"), gen.build("rollback")
    assert act["name"] == "Reflex P1 Act" and rb["name"] == "Reflex P1 Rollback"
    assert act["connections"] == rb["connections"]
    assert act["settings"] == rb["settings"]
    an = {n["name"]: n for n in act["nodes"]}
    rn = {n["name"]: n for n in rb["nodes"]}
    assert set(an) == set(rn)
    differing = {name for name in an
                 if json.dumps(_no_ids(an[name]["parameters"]), sort_keys=True)
                 != json.dumps(_no_ids(rn[name]["parameters"]), sort_keys=True)}
    assert differing == {"Reflex dispatch", "Claims valid", "Sign claim", "Wazuh AR",
                         "Sign callback"}
    assert an["Reflex dispatch"]["parameters"]["path"] == "reflex-p1-act"
    assert rn["Reflex dispatch"]["parameters"]["path"] == "reflex-p1-rollback"
    ar_act = an["Wazuh AR"]["parameters"]["jsonBody"]
    ar_rb = rn["Wazuh AR"]["parameters"]["jsonBody"]
    assert "'add'" in ar_act and "String(p.block_until)" in ar_act
    assert "'unblock'" in ar_rb and "'0'" in ar_rb and "block_until" not in ar_rb
    for name in ("Sign claim", "Sign callback"):
        assert "purpose: 'act'" in an[name]["parameters"]["claimsJson"]
        assert "purpose: 'rollback'" in rn[name]["parameters"]["claimsJson"]


def test_verify_dispatch_reads_the_bearer_value_after_the_scheme_check():
    gen = _gen()
    for purpose in ("act", "rollback"):
        wf = gen.build(purpose)
        nodes = {n["name"]: n for n in wf["nodes"]}
        verify = nodes["Verify dispatch"]["parameters"]
        assert verify["operation"] == "verify"
        assert verify["token"] == "={{ $json.headers.authorization.slice(7) }}"
        assert verify["options"] == {"algorithm": "HS256", "ignoreExpiration": False,
                                     "ignoreNotBefore": False, "clockTolerance": 0}
        assert wf["connections"]["Bearer scheme"]["main"][0] == [
            {"node": "Verify dispatch", "type": "main", "index": 0}]
