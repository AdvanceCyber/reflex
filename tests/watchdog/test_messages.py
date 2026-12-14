"""Telegram texts of the host watchdog: fix steps, dedupe, limits (erratum E-04)."""

from __future__ import annotations

from reflex.watchdog import checks, messages
from reflex.watchdog.messages import AlertItem
from watchdog_support import FakeProbe, make_config

NOW = 1_800_000_000.0
# Split so the forbidden-strings gate (10.6) does not match this file itself.
FORBIDDEN = ("parse" + "_mode", "GOVERNANCE" + "_BOT" + "_TOKEN", "telegram" + "_approval",
             "set" + "Webhook", "delete" + "Webhook")


def _item(check_id: str, fix: tuple[str, ...], kind: str = "alert",
          since: float | None = NOW - 120) -> AlertItem:
    return AlertItem(check_id, f"Title {check_id}", f"detail of {check_id}", kind, since, 2, fix)


def test_alert_lists_problem_since_and_numbered_fix_steps():
    text = messages.render_alert([_item("netfilter", checks.FIX_NETFILTER)], NOW)
    lines = text.splitlines()
    assert lines[0] == "Reflex watchdog: DOWN"
    assert "[netfilter] Title netfilter" in lines
    assert "  Problem: detail of netfilter" in lines
    assert "  Failing since 2027-01-15 07:58 UTC (2 min ago), 2 failed run(s)" in lines
    assert "For netfilter:" in lines
    for n, step in enumerate(checks.FIX_NETFILTER, 1):
        assert f"{n}. {step}" in lines
    assert lines[-1].startswith('When it is fixed press "Fixed, re-check now"')


def test_shared_fix_steps_are_printed_once():
    a = _item("compose-db", checks.fix_compose("db"))
    b = _item("http-machine-local-healthz",
              checks.fix_http(8470, "127.0.0.1", "127.0.0.1:8470", "reflex-machine", "/healthz"))
    c = _item("worker-heartbeat", checks.FIX_HEARTBEAT)
    text = messages.render_alert([a, b, c], NOW)
    restart = "If the service is down or stuck: systemctl restart reflex-compose.service"
    assert text.count("Restart the stack the supported way") == 1
    assert text.count(restart) == 1
    numbers = [int(line.split(".", 1)[0]) for line in text.splitlines()
               if line[:1].isdigit()]
    assert numbers == list(range(1, len(numbers) + 1))


def test_identical_fix_lists_get_one_heading():
    text = messages.render_alert([_item("compose-db", checks.fix_compose("x")),
                                  _item("compose-migrate", checks.fix_compose("x"))], NOW)
    assert "For compose-db:" in text and "For compose-migrate:" not in text


def test_kind_labels():
    assert messages.render_alert([_item("a", (), "realert")], NOW).startswith(
        "Reflex watchdog: STILL DOWN\n")
    assert "STILL DOWN after your re-check" in messages.render_alert(
        [_item("a", (), "realert"), _item("b", (), "recheck_failed")], NOW).splitlines()[0]
    assert "snooze ended" in messages.render_alert([_item("a", (), "snooze_expired")], NOW)
    assert "Failing since unknown, 2 failed run(s)" in messages.render_alert(
        [_item("a", (), since=None)], NOW)


def test_long_alert_is_truncated_under_the_telegram_limit():
    items = [_item(f"check-{i}", tuple(f"step {i}-{j} " + "x" * 80 for j in range(5)))
             for i in range(40)]
    text = messages.render_alert(items, NOW)
    assert len(text) == messages.MAX_TEXT
    assert text.endswith(messages.TRUNCATED)


def test_resolved_passed_snoozed_texts():
    text = messages.render_resolved([("netfilter", "Rules", NOW - 3720),
                                     ("mesh-wt0", "Mesh", None)], "auto", NOW)
    assert text.splitlines()[0] == "Reflex watchdog: Resolved"
    assert "Resolved: netfilter (Rules, down 1 h 2 min)" in text
    assert "Resolved: mesh-wt0 (Mesh)" in text
    assert messages.render_resolved([("a", "A", NOW - 60)], "recheck", NOW).startswith(
        "Reflex watchdog: Resolved after your re-check")
    assert messages.render_passed(["a", "b"]).endswith("nothing was failing: a, b")
    assert "snoozed until 2027-01-15 09:00 UTC: a, b." in messages.render_snoozed(
        ["a", "b"], NOW + 3600)
    assert "nothing to snooze" in messages.render_nothing_to_snooze()


def test_every_real_check_renders_without_forbidden_strings(tmp_path):
    cfg = make_config(tmp_path, WATCHDOG_TEST_AGENT_CONTAINER="agent", WATCHDOG_ENGINE_CHECK_ENABLED="1",
                      WATCHDOG_ENGINE_ADDR="100.64.0.20:8471")
    probe = FakeProbe(mesh_ok=False, netfilter_rc=2, compose_rc=1, heartbeat_rc=1,
                      tcp_error="TimeoutError", agent_running="false")
    probe.http = {(a, p, path): 502 for a, p in (("100.64.0.10", 8470), ("127.0.0.1", 8470),
                                                 ("127.0.0.1", 8472))
                  for path in ("/livez", "/healthz")}
    results = checks.run_checks(cfg, probe)
    assert results and not any(r.ok for r in results)
    items = [AlertItem(r.check_id, r.title, r.detail, "alert", NOW - 60, 2, r.fix)
             for r in results]
    text = messages.render_alert(items, NOW)
    assert len(text) <= messages.MAX_TEXT
    for word in FORBIDDEN:
        assert word not in text
