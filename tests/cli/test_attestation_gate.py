"""AT-073 (cases a to e, g; f is marker ``wp16``): the attestation rule and the 12.9
test-agent identity gate [REQ-CISO-007, REQ-DSP-005, REQ-CISO-035].

Covers QA ADV-GATE-01 to ADV-GATE-10 and W-N1-01 to W-N1-10 (W-N1-05, W-N1-06
and case f, rollbacks under the gate, carry marker ``wp16``; W-N1-11 and W-N1-12
are S and V steps). A failed gate stops acts only: no process exits, intake continues.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import secrets

import pytest

from conftest import TEST_AGENT_ID, TEST_AGENT_NAME
from p1_support import GLOBAL_V4, MACHINE_ENV, enable_p1, last_outcome, post, runs
from reflex.config import ConfigError, load_runtime_paths, load_settings
from reflex.constants import EX_CONFIG, TENANT_ZERO_ID
from reflex.domain.text import untrusted
from reflex.services import test_agent_gate as gate
from reflex.services.sweep import production_items
from reflex.worker import scheduler
from reflex.worker.main import Worker
from reflex.worker.scheduler import production_steps

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-073")]

X, Y = GLOBAL_V4[30], GLOBAL_V4[31]
WRONG = "reflex-test-02"
GATE_ACTOR = "system:test_agent_gate"
REASON = "investigated: the test VM was renamed"


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def store_alert(db, *, agent_id: str = TEST_AGENT_ID, agent_name: str = TEST_AGENT_NAME,
                received_at=None) -> str:
    """Insert one stored alert (and its incident) as the superuser; return its ID."""
    with db.connect("super") as conn:
        when = received_at or conn.execute("SELECT clock_timestamp()").fetchone()[0]
        incident = conn.execute(
            "INSERT INTO reflex.incidents (tenant_id, group_key_type, rule_agent_key,"
            " first_seen, last_seen, alert_count, max_level, rule_ids, agent_ids)"
            " VALUES (%s, 'rule_agent', %s, %s, %s, 1, 10, '{101470}', %s) RETURNING id",
            (TENANT_ZERO_ID, f"101470|{agent_id}", when, when, [agent_id])).fetchone()[0]
        return str(conn.execute(
            "INSERT INTO reflex.alerts (tenant_id, incident_id, manager_name, wazuh_alert_id,"
            " wazuh_timestamp, rule_id, rule_level, rule_description, agent_id, agent_name,"
            " raw, raw_sha256, received_at) VALUES (%s, %s, 'wazuh.manager', %s, %s, '101470',"
            " 10, 'Reflex self-test', %s, %s, '{}'::jsonb, %s, %s) RETURNING id",
            (TENANT_ZERO_ID, incident, secrets.token_hex(8), when, agent_id, agent_name,
             hashlib.sha256(b"{}").digest(), when)).fetchone()[0])


def gate_value(source):
    return source.setting("test_agent_gate")


def gate_changes(source) -> list[tuple]:
    return [r for r in source.query(
        "SELECT seq, actor_type, actor_id, payload FROM reflex.ledger"
        " WHERE event_type = 'config_changed' ORDER BY seq")
        if r[2] == GATE_ACTOR]


def gate_notices(source) -> list[tuple]:
    return source.query("SELECT desired_text, priority FROM reflex.telegram_messages"
                        " WHERE kind = 'notice' AND desired_text LIKE %s ORDER BY id",
                        ("%reports a name other than the pinned one%",))


def config_change_count(source) -> int:
    return source.query("SELECT count(*) FROM reflex.ledger"
                        " WHERE event_type = 'config_changed'")[0][0]


def _worker(harness, **kw) -> Worker:
    return Worker(load_settings(harness.environ), load_runtime_paths(harness.environ),
                  password=harness.db.cluster.app_password, lock_retry_s=0.2,
                  probe_interval_s=0.2, tick_s=0.2, pool_max_size=3,
                  tick_steps=production_steps(), sweep_items=production_items(), **kw)


async def _until(predicate, timeout: float = 15.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not reached in time")
        await asyncio.sleep(0.05)


async def _run_worker(harness, seconds: float = 1.0) -> int:
    """Start a production worker, let it sweep and tick for ``seconds``, stop it."""
    w = _worker(harness)
    stop = asyncio.Event()
    task = asyncio.ensure_future(w.run(stop))
    try:
        await asyncio.wait_for(w.active.wait(), 15)
        before = harness.setting("scheduler_last_tick_at")
        await _until(lambda: harness.setting("scheduler_last_tick_at") not in (None, before))
        await asyncio.sleep(seconds)
    finally:
        stop.set()
    return await asyncio.wait_for(task, 15)


# --------------------------------------------------------------------------
# (a) W-N1-01 / W-N1-02: startup completes, the sweep engages once
# --------------------------------------------------------------------------
async def test_a_worker_startup_engages_the_gate_once(make_worker):
    harness = await make_worker()
    harness.set_setting("dispatch_enabled", True)
    alert_id = store_alert(harness.db, agent_name=WRONG)

    assert await _run_worker(harness) == 0  # no exit 78 (critic N-1)
    value = gate_value(harness)
    assert value["failed"] is True and value["alert_id"] == alert_id
    assert value["detected_at"] and value["baseline_alert_id"] is None
    assert harness.setting("dispatch_enabled") is False
    assert harness.query("SELECT updated_by FROM reflex.settings WHERE tenant_id IS NULL"
                         " AND key = 'dispatch_enabled'") == [(GATE_ACTOR,)]
    changes = gate_changes(harness)
    assert [(c[1], c[3]["setting"]) for c in changes] == [("system", "test_agent_gate"),
                                                         ("system", "dispatch_enabled")]
    assert changes[0][3]["note"] == f"test_agent_name_mismatch alert {alert_id}"
    assert json.loads(changes[0][3]["old"])["failed"] is False
    assert json.loads(changes[0][3]["new"]) == value
    assert (changes[1][3]["old"], changes[1][3]["new"], changes[1][3]["note"]) \
        == ("true", "false", "test_agent_name_mismatch")
    notices = gate_notices(harness)
    assert len(notices) == 1 and notices[0][1] == 2
    assert alert_id in notices[0][0] and TEST_AGENT_ID in notices[0][0]

    # More ticks and restarts add nothing (W-N1-01, W-N1-02).
    for _ in range(3):
        assert await _run_worker(harness, seconds=0.6) == 0
    assert len(gate_changes(harness)) == 2 and len(gate_notices(harness)) == 1


async def test_a_machine_starts_and_takes_intake_with_a_mismatch_stored(make_machine,
                                                                       make_worker):
    harness = await make_worker()
    store_alert(harness.db, agent_name=WRONG)
    await gate.gate_step(harness.ctx)
    for _ in range(3):  # W-N1-02: every start answers
        m = await make_machine(env=MACHINE_ENV, pool_size=1)
        assert (await m.client.get("/livez")).status_code == 200
    resp = await m.post(_other_agent_alert())
    assert resp.status_code == 202  # W-N1-03
    assert m.query("SELECT count(*) FROM reflex.ledger WHERE event_type = 'alert_received'"
                   )[0][0] == 1


def _other_agent_alert() -> dict:
    from p1_support import alert

    return alert(X, agent_id="011", agent_name="web-01", rule_id="5763")


# --------------------------------------------------------------------------
# (b) ADV-GATE-01 / ADV-GATE-10 / W-N1-03 / W-N1-04: intake under a mismatch
# --------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["Reflex-Test-01", "reflex-test-01 ", "reflex-test-01​",
                                  "reflex‐test-01", WRONG])
async def test_b_mismatching_name_is_target_not_enabled_then_the_gate_engages(
        make_machine, make_worker, name):
    m = await make_machine(env=MACHINE_ENV, pool_size=1)
    enable_p1(m.db)
    await post(m, X, agent_name=name)  # 202, alert_received, no exit
    event, payload = last_outcome(m)
    assert (event, payload["reason"]) == ("proposal_skipped", "target_not_enabled")
    harness = await make_worker()
    engaged = await gate.gate_step(harness.ctx)  # the next tick
    assert engaged is not None and engaged.dispatch_switched_off is True
    assert gate_value(harness)["failed"] is True


async def test_b_intake_while_the_gate_is_failed(make_machine, make_worker, cli):
    m = await make_machine(env=MACHINE_ENV, pool_size=1)
    enable_p1(m.db)
    store_alert(m.db, agent_name=WRONG)
    harness = await make_worker()
    await gate.gate_step(harness.ctx)

    resp = await m.post(_other_agent_alert())  # another agent: 202 and alert_received
    assert resp.status_code == 202
    await post(m, Y)  # the pinned agent under its pinned name: no proposal
    event, payload = last_outcome(m)
    assert (event, payload["reason"]) == ("proposal_skipped", "dispatch_disabled")
    assert runs(m) == []
    status = cli("status")
    assert status.code == 0, status.err
    assert status.json()["test_agent_gate_failed"] is True  # W-N1-04


# --------------------------------------------------------------------------
# (c) a pending proposal is denied by the next tick (A-47)
# --------------------------------------------------------------------------
async def test_c_pending_proposal_denied_by_the_next_tick(make_machine, make_worker):
    m = await make_machine(env=MACHINE_ENV, pool_size=1)
    enable_p1(m.db)
    await post(m, X)
    (run_id, *_), = runs(m)
    updated = m.query("SELECT updated_at FROM reflex.runs WHERE id = %s", (run_id,))[0][0]
    await post(m, Y, agent_name=WRONG)  # the mismatching alert arrives

    harness = await make_worker()
    await scheduler.step_test_agent_gate(harness.ctx)  # tick order: gate first ...
    await scheduler.step_revalidation(harness.ctx)  # ... then revalidation

    (state, reason, run_updated), = m.query(
        "SELECT state, state_reason, updated_at FROM reflex.runs WHERE id = %s", (run_id,))
    assert (state, reason) == ("denied", "revalidation:dispatch_disabled")
    assert run_updated > updated
    (status, decided_reason, channel, approver), = m.query(
        "SELECT status, decided_reason, decided_channel, decided_by_approver_id"
        " FROM reflex.approvals WHERE run_id = %s", (run_id,))
    assert (status, decided_reason, channel, approver) == (
        "denied", "revalidation:dispatch_disabled", "system", None)
    assert m.query("SELECT channel, decision, presented_identifier, outcome, reason"
                   " FROM reflex.decisions WHERE run_id = %s", (run_id,)) == [
        ("system", "none", "system:revalidation", "refused", "revalidation:dispatch_disabled")]
    (actor_type, actor_id, payload), = m.query(
        "SELECT actor_type, actor_id, payload FROM reflex.ledger"
        " WHERE event_type = 'decision_refused'")
    assert (actor_type, actor_id, payload["reason"]) == (
        "system", "system:revalidation", "revalidation:dispatch_disabled")
    text, buttons, priority = m.query(
        "SELECT desired_text, desired_buttons, priority FROM reflex.telegram_messages"
        " WHERE run_id = %s AND kind = 'card'", (run_id,))[0]
    assert "Status: Denied: proposal no longer valid (dispatch_disabled). No action taken." \
        in text
    assert "Deadline:" not in text and buttons == [] and priority == 0
    # A second tick finds nothing more to do.
    await scheduler.step_revalidation(harness.ctx)
    assert len(m.query("SELECT 1 FROM reflex.decisions")) == 1


# --------------------------------------------------------------------------
# (d) W-N1-04: the CLI refuses enable, set-params and dispatch enable
# --------------------------------------------------------------------------
async def test_d_cli_refuses_while_failed_or_failing(cli, make_worker):
    alert_id = store_alert(cli.db, agent_name=WRONG)
    before = config_change_count(cli)
    # Failing now (the tick has not run yet): refused with the alert named.
    for argv in (("playbook", "enable", "P1"),
                 ("playbook", "set-params", "P1", "--block-duration-s", "600"),
                 ("dispatch", "enable")):
        result = cli(*argv)
        assert result.code == 1, (argv, result.err)
        assert result.error()["error"] == "test_agent_name_mismatch"
        assert result.error()["alert_id"] == alert_id
    harness = await make_worker()
    await gate.gate_step(harness.ctx)
    before = config_change_count(cli)
    for argv in (("playbook", "enable", "P1"),
                 ("playbook", "set-params", "P1", "--block-duration-s", "600"),
                 ("dispatch", "enable")):
        result = cli(*argv)
        assert result.code == 1 and result.error()["error"] == "test_agent_name_mismatch"
    assert config_change_count(cli) == before
    assert cli.query("SELECT enabled, block_duration_s FROM reflex.tenant_playbooks") \
        == [(False, 3600)]


# --------------------------------------------------------------------------
# (e) recovery (W-N1-07, W-N1-08, W-N1-09, ADV-GATE-09)
# --------------------------------------------------------------------------
async def test_e_gate_clear_while_not_failed(cli):
    before = config_change_count(cli)
    result = cli("test-agent", "gate-clear", "--reason", REASON)
    assert result.code == 1 and result.error()["error"] == "test_agent_gate_not_failed"
    assert config_change_count(cli) == before


async def test_e_recovery_with_the_pin_corrected(cli, make_worker):
    harness = await make_worker()
    harness.set_setting("dispatch_enabled", True)
    alert_id = store_alert(cli.db, agent_name=WRONG)
    await gate.gate_step(harness.ctx)
    failed = gate_value(cli)

    # Mismatch still in the window, no --accept-alert: refused, nothing changed.
    before = config_change_count(cli)
    result = cli("test-agent", "gate-clear", "--reason", REASON)
    assert result.code == 1
    assert result.error() | {} == {**result.error(), "error": "test_agent_name_mismatch",
                                   "alert_id": alert_id}
    for bad in ("x" * 9, "x" * 501):  # W-N1-07 lengths
        assert cli("test-agent", "gate-clear", "--reason", bad).code == 64
    assert gate_value(cli) == failed and config_change_count(cli) == before

    corrected = {"REFLEX_TEST_AGENT_NAME": WRONG}  # the pin fixed in the environment
    status = cli("test-agent", "gate-status", extra=corrected).json()
    assert status["failed"] is True and status["mismatches"] == []
    result = cli("test-agent", "gate-clear", "--reason", "x" * 10, extra=corrected)
    assert result.code == 0, result.err
    out = result.json()
    assert out["changed"] is True and out["dispatch_enabled"] is False
    assert out["test_agent_gate"] == {"failed": False, "alert_id": None, "detected_at": None,
                                      "baseline_received_at": None, "baseline_alert_id": None}
    assert gate_value(cli) == out["test_agent_gate"]
    assert config_change_count(cli) == before + 1
    (seq, actor_id, payload), = cli.config_changes()[-1:]
    assert seq == out["ledger_seq"] and actor_id.startswith("cli:")
    assert payload["setting"] == "test_agent_gate" and payload["note"] == "x" * 10
    assert json.loads(payload["old"]) == failed
    assert cli.setting("dispatch_enabled") is False  # never lifted by the clear
    result = cli("dispatch", "enable", extra=corrected)
    assert result.code == 0, result.err
    assert cli.setting("dispatch_enabled") is True


async def test_e_recovery_accepting_an_anomalous_alert(cli, make_worker):
    harness = await make_worker()
    older = store_alert(cli.db, agent_name=WRONG)
    newest = store_alert(cli.db, agent_name="reflex-test-03")
    await gate.gate_step(harness.ctx)
    assert gate_value(cli)["alert_id"] == newest
    failed = gate_value(cli)
    before = config_change_count(cli)

    result = cli("test-agent", "gate-clear", "--reason", REASON, "--accept-alert", older)
    assert result.code == 1 and result.error()["error"] == "test_agent_name_mismatch"
    assert result.error()["alert_id"] == newest
    assert gate_value(cli) == failed and config_change_count(cli) == before

    result = cli("test-agent", "gate-clear", "--reason", "y" * 500,
                 "--accept-alert", newest.upper())
    assert result.code == 0, result.err
    value = gate_value(cli)
    received = cli.query("SELECT received_at FROM reflex.alerts WHERE id = %s", (newest,))[0][0]
    assert value["failed"] is False and value["baseline_alert_id"] == newest
    assert dt.datetime.fromisoformat(value["baseline_received_at"].replace("Z", "+00:00")) \
        == received
    assert config_change_count(cli) == before + 1

    # A later matching alert keeps it clear; an alert older than the baseline is ignored.
    store_alert(cli.db)
    store_alert(cli.db, agent_name=WRONG, received_at=received - dt.timedelta(minutes=5))
    assert await gate.gate_step(harness.ctx) is None
    assert gate_value(cli)["failed"] is False
    assert cli("test-agent", "gate-status").json()["mismatches"] == []

    # A later mismatching alert fires it again: a new notice and new entries.
    again = store_alert(cli.db, agent_name=WRONG)
    engaged = await gate.gate_step(harness.ctx)
    assert engaged is not None and engaged.alert_id == again
    assert engaged.dispatch_switched_off is False  # dispatch was already off
    value = gate_value(cli)
    assert value["failed"] is True and value["baseline_alert_id"] == newest
    assert len(gate_notices(cli)) == 2
    assert [c[3]["setting"] for c in gate_changes(cli)] == ["test_agent_gate",
                                                           "test_agent_gate"]


async def test_w_n1_10_integrity_failed_still_refuses_dispatch_enable(cli):
    cli.set_setting("integrity_failed", True)
    result = cli("dispatch", "enable")
    assert result.code == 1 and result.error()["error"] == "integrity_failed"
    assert cli.setting("dispatch_enabled") is False


# --------------------------------------------------------------------------
# (g) ADV-GATE-08: the scan covers every row since the baseline (QA G-18)
# --------------------------------------------------------------------------
async def test_g_one_mismatch_then_25_matching_alerts(cli, make_worker):
    harness = await make_worker()
    with cli.db.connect("super") as conn:
        start = conn.execute("SELECT now()").fetchone()[0]
    mismatch = store_alert(cli.db, agent_name=WRONG, received_at=start)
    for i in range(25):
        store_alert(cli.db, received_at=start + dt.timedelta(seconds=i + 1))
    engaged = await gate.gate_step(harness.ctx)
    assert engaged is not None and engaged.alert_id == mismatch
    status = cli("test-agent", "gate-status").json()
    assert status["failed"] is True and status["alert_id"] == mismatch
    assert [x["alert_id"] for x in status["mismatches"]] == [mismatch]
    assert status["pinned_agent_id"] == TEST_AGENT_ID
    assert status["pinned_agent_name"] == TEST_AGENT_NAME


# --------------------------------------------------------------------------
# ADV-GATE-02: hostile names are shown only through untrusted()
# --------------------------------------------------------------------------
HOSTILE = ["evil\x1b[31m\x07name", "‮evil-bidi", "<script>alert(1)</script>",
           "A" * 5000]


async def test_hostile_names_never_reach_the_setting_or_the_ledger(cli, make_worker):
    harness = await make_worker()
    with cli.db.connect("super") as conn:
        start = conn.execute("SELECT now()").fetchone()[0]
    ids = [store_alert(cli.db, agent_name=name, received_at=start + dt.timedelta(seconds=i))
           for i, name in enumerate(HOSTILE)]
    assert await gate.gate_step(harness.ctx) is not None
    status = cli("test-agent", "gate-status")
    shown = {x["alert_id"]: x["agent_name"] for x in status.json()["mismatches"]}
    expected = zip(ids, HOSTILE, strict=True)
    assert shown == {i: untrusted(n, gate.AGENT_NAME_LIMIT) for i, n in expected}
    # Control and bidi characters are neutralised and the length is capped; markup stays
    # text in this JSON output (HTML escaping belongs to the pages).
    raw = json.loads(status.out)
    assert all("\x1b" not in x["agent_name"] and "‮" not in x["agent_name"]
               and len(x["agent_name"]) <= gate.AGENT_NAME_LIMIT + 1
               for x in raw["mismatches"])
    stored = json.dumps(gate_value(cli)) + json.dumps(
        [r[0] for r in cli.query("SELECT payload FROM reflex.ledger")]) + "".join(
        r[0] for r in cli.query("SELECT desired_text FROM reflex.telegram_messages"))
    for marker in ("evil", "script", "A" * 50):
        assert marker not in stored


# --------------------------------------------------------------------------
# ADV-GATE-03 / ADV-GATE-04: configuration errors
# --------------------------------------------------------------------------
BAD_IDS = ["000", "005", "008", "010", "011", "012", " 008", "8", "008\n"]
BAD_NAMES = [None, "", "bad name!", "x" * 65, "reflex‐test-01"]


@pytest.mark.parametrize("agent_id", BAD_IDS)
def test_production_or_malformed_test_agent_id_is_a_config_error(cli, agent_id):
    env = dict(cli.environ, REFLEX_TEST_AGENT_ID=agent_id)
    with pytest.raises(ConfigError):
        load_settings(env)
    result = cli("status", extra={"REFLEX_TEST_AGENT_ID": agent_id})
    assert result.code == EX_CONFIG


@pytest.mark.parametrize("agent_name", BAD_NAMES)
def test_absent_or_malformed_test_agent_name_is_a_config_error(cli, agent_name):
    env = dict(cli.environ)
    env.pop("REFLEX_TEST_AGENT_NAME")
    if agent_name is not None:
        env["REFLEX_TEST_AGENT_NAME"] = agent_name
    with pytest.raises(ConfigError):
        load_settings(env)


@pytest.mark.parametrize("env", [{"REFLEX_TEST_AGENT_ID": "008"},
                                 {"REFLEX_TEST_AGENT_ID": "8"},
                                 {"REFLEX_TEST_AGENT_NAME": "bad name!"}])
def test_worker_and_machine_exit_78(monkeypatch, tmp_path, env):
    from reflex.web.machine_app import build_from_env
    from reflex.worker.main import main as worker_main

    monkeypatch.setenv("REFLEX_TEST_AGENT_NAME", TEST_AGENT_NAME)
    monkeypatch.setenv("REFLEX_SECRETS_DIR", str(tmp_path))
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    with pytest.raises(SystemExit) as exc:
        worker_main([])
    assert exc.value.code == EX_CONFIG
    with pytest.raises(SystemExit) as exc:
        build_from_env()
    assert exc.value.code == EX_CONFIG


# --------------------------------------------------------------------------
# ADV-GATE-05 / ADV-GATE-06 / ADV-GATE-07: the attestation rule
# --------------------------------------------------------------------------
@pytest.mark.parametrize("agents", ["008", "000", " 008", "8", "008,reflex-test-01",
                                    "013,008"])
def test_set_params_naming_a_production_agent_needs_attestation(cli, agents):
    before = config_change_count(cli)
    result = cli("playbook", "set-params", "P1", "--target-agent-ids", agents)
    assert result.code == 1 and result.error()["error"] == "attestation_required", result.err
    assert config_change_count(cli) == before


def test_enable_with_a_production_agent_needs_attestation(cli):
    cli.execute("UPDATE reflex.tenant_playbooks SET target_agent_ids = '{013,008}'")
    before = config_change_count(cli)
    result = cli("playbook", "enable", "P1")
    assert result.code == 1 and result.error()["error"] == "attestation_required"
    assert config_change_count(cli) == before
    assert cli.query("SELECT enabled FROM reflex.tenant_playbooks") == [(False,)]


async def test_direct_db_008_is_target_not_enabled_and_denied_on_revalidation(
        make_machine, make_worker):
    m = await make_machine(env=MACHINE_ENV, pool_size=1)
    enable_p1(m.db, agents=("013", "008"), attestation=True)
    await post(m, X, agent_id="008", agent_name="web-08")  # proposal while attested
    (run_id, *_), = runs(m)
    with m.db.connect("super") as conn:  # attestation withdrawn by direct edit
        conn.execute("UPDATE reflex.settings SET value = 'false' WHERE tenant_id IS NULL"
                     " AND key = 'action_attestation'")
    await post(m, Y, agent_id="008", agent_name="web-08")
    assert last_outcome(m)[1]["reason"] == "target_not_enabled"
    harness = await make_worker()
    await scheduler.step_revalidation(harness.ctx)
    assert m.query("SELECT state, state_reason FROM reflex.runs WHERE id = %s",
                   (run_id,)) == [("denied", "revalidation:target_not_enabled")]


async def test_pin_change_after_a_proposal_denies_it(make_machine, make_worker):
    m = await make_machine(env=MACHINE_ENV, pool_size=1)
    enable_p1(m.db)
    await post(m, X)
    (run_id, *_), = runs(m)
    unchanged = await make_worker()
    await scheduler.step_revalidation(unchanged.ctx)
    assert m.query("SELECT state FROM reflex.runs WHERE id = %s", (run_id,)) == [("proposed",)]
    repinned = await make_worker(env={"REFLEX_TEST_AGENT_NAME": "reflex-test-09"})
    await scheduler.step_revalidation(repinned.ctx)  # snapshot agent_name vs new pin (A-39)
    assert m.query("SELECT state, state_reason FROM reflex.runs WHERE id = %s",
                   (run_id,)) == [("denied", "revalidation:target_not_enabled")]


# --------------------------------------------------------------------------
# (f) marker wp16, W-N1-05, W-N1-06: rollbacks continue while the gate is failed
# --------------------------------------------------------------------------
GATE_SRC = GLOBAL_V4[32:35]


@pytest.fixture
async def gated(make_worker, make_machine):
    """Three ``active`` runs, then the gate engaged by a mismatching stored alert."""
    from engine_support import build
    from p1_support import assert_unseeded
    from rollback_support import active, tick

    assert_unseeded(*GATE_SRC)
    env = await build(make_worker, make_machine)
    runs_ = [await active(env, src) for src in GATE_SRC]
    store_alert(env.worker.db, agent_name=WRONG)
    await tick(env)
    assert gate_value(env.worker)["failed"] is True
    assert env.worker.setting("dispatch_enabled") is False
    return env, runs_


@pytest.mark.wp16
async def test_f_rollbacks_reach_rolled_back_while_the_gate_is_failed(gated):
    from rollback_support import one_rollback, operator_user, page, request, tick

    env, (expiring, manual_tg, manual_page) = gated

    async def finish(run_id: str) -> None:
        rb = await one_rollback(env)
        assert rb.run_id == run_id
        assert (await env.claim(rb.dispatched)).status_code == 200  # rollback claim 200
        assert (await env.callback(rb.dispatched)).json() == {"status": "recorded",
                                                              "applied": True}
        assert env.run(run_id)["state"] == "rolled_back"

    # Manual request on each channel (W-N1-05): Telegram approver, then the page.
    await env.freeze(env.worker.db_now())
    assert (await request(env, manual_tg.run_id)).accepted
    await finish(manual_tg.run_id)
    assert (await request(env, manual_page.run_id, page(operator_user(env)))).accepted
    await finish(manual_page.run_id)
    # T12 at block_expires_at.
    await env.freeze(env.run(expiring.run_id)["block_expires_at"])
    await tick(env)  # every tick step still runs (no failed step) under the gate
    assert env.payloads("block_expiry_triggered", expiring.run_id) != []
    await finish(expiring.run_id)
    assert gate_value(env.worker)["failed"] is True  # still failed; acts stay stopped


@pytest.mark.wp16
async def test_w_n1_06_failing_rollbacks_run_to_rollback_failed_under_the_gate(gated):
    from rollback_support import fail_cycle, request, rollback_row

    env, (run, _b, _c) = gated
    t0 = env.worker.db_now()
    await env.freeze(t0)
    assert (await request(env, run.run_id)).accepted
    await fail_cycle(env, run.run_id, t0, probe_early=True)
    row = rollback_row(env, run.run_id)
    assert (row["state"], row["attempts"]) == ("rollback_failed", 6)
    assert env.payloads("rollback_failed", run.run_id)[0]["attempts"] == 6
    assert gate_value(env.worker)["failed"] is True
