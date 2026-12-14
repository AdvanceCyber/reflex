"""Operator pages and their fields (spec 5.10.1 to 5.10.3) [REQ-UI-001, REQ-UI-002,
REQ-CISO-010, REQ-CISO-032, REQ-PB-008, REQ-DATA-002].

Each page of 5.10.3 renders its listed fields: sign-in form only; pending rows
ordered by deadline with the empty state; incident summary, alerts (invalid
and purged cases) and the proposal block with the approve and deny forms only
for an approver of the tenant; run fields, digest, state history and the
Roll back form by state and role; ledger page with the cached verify; error
pages with fixed sentences.
"""

from __future__ import annotations

import re

import pytest

from operator_support import csrf_from
from reflex.constants import TENANT_ZERO_ID
from reflex.ledger.append import append_events
from reflex.ledger.events import Event

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-048")]

TIME_RE = r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC"
UUID_RE = r"[0-9a-f-]{36}"
HEX64_RE = r"[0-9a-f]{64}"


def _append(operator, event: Event) -> None:
    with operator.db.connect("app") as conn, conn.transaction():
        append_events(conn, event)


async def _signed(operator, *, approver: bool = True, operator_role: bool = True,
                  username: str = "alice"):
    user_id, password = operator.create_user(
        username, operator=operator_role,
        approver_of=(TENANT_ZERO_ID,) if approver else ())
    client, token = await operator.signed_in(username, password)
    return client, token, user_id


async def test_login_page_has_only_the_form(operator):
    client = await operator.client()
    page = await client.get("/login", params={"next": "/runs/abc"})
    assert page.status_code == 200
    html = page.text
    assert 'name="username"' in html and 'name="password"' in html and "Sign in" in html
    assert 'name="login_csrf"' in html and 'name="next" value="/runs/abc"' in html
    assert "<header>" not in html and "/logout" not in html and "Pending" not in html
    bad = await client.get("/login", params={"next": "//evil.example"})
    assert 'name="next" value=""' in bad.text


async def test_root_redirects(operator):
    anonymous = await operator.client()
    response = await anonymous.get("/")
    assert (response.status_code, response.headers["location"]) == (303, "/login?next=%2F")
    client, _token, _uid = await _signed(operator)
    response = await client.get("/")
    assert (response.status_code, response.headers["location"]) == (303, "/pending")


async def test_page_without_session_redirects_with_next(operator):
    client = await operator.client()
    response = await client.get("/incidents/7e1a0000-0000-4000-8000-00000000ffff")
    assert response.status_code == 303
    assert response.headers["location"] == (
        "/login?next=%2Fincidents%2F7e1a0000-0000-4000-8000-00000000ffff")


async def test_pending_page_rows_and_empty_state(operator):
    client, _token, _uid = await _signed(operator)
    empty = await client.get("/pending")
    assert "Pending approvals" in empty.text and "No pending approvals." in empty.text
    later = operator.insert_proposal(srcip="198.18.0.21", agent_name="agent-late")
    sooner = operator.insert_proposal(srcip="198.18.0.22", agent_name="agent-soon", alerts=3)
    operator.insert_proposal(srcip="198.18.0.23", approval="denied", state="denied")
    operator.execute("UPDATE reflex.approvals SET deadline = now() + interval '2 minutes'"
                     " WHERE run_id = %s", (sooner["run_id"],))
    html = (await client.get("/pending")).text
    assert "No pending approvals." not in html
    assert html.index("198.18.0.22") < html.index("198.18.0.21")
    assert "198.18.0.23" not in html
    assert "agent-soon (013)" in html
    assert f'href="/incidents/{sooner["incident_id"]}">Open</a>' in html
    assert re.search(r'<time class="countdown" datetime="\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z">'
                     + TIME_RE + "</time>", html)
    row = html[html.index("198.18.0.22"):html.index("198.18.0.21")]
    assert "<td>101470</td>" in row and "<td>12</td>" in row and "<td>3</td>" in row
    assert later["incident_id"] in html


async def test_incident_page_summary_alerts_and_proposal(operator):
    ids = operator.insert_proposal(srcip="198.18.0.31", rule_description="Brute force from x",
                                   enrichment={"abuseipdb": {"score": 87, "reports": 12},
                                               "greynoise": {"classification": "malicious",
                                                             "name": "scanner.example"}})
    operator.execute(
        "INSERT INTO reflex.alerts (tenant_id, incident_id, manager_name, wazuh_alert_id,"
        " wazuh_timestamp, rule_id, rule_level, rule_description, agent_id, agent_name,"
        " srcip_raw, srcip_invalid, raw, raw_sha256, raw_purged_at, received_at) VALUES"
        " (%s, %s, 'wazuh.manager', 'second', now(), '5763', 10, 'later alert', '013',"
        " 'reflex-test-01', 'not-an-ip', true, NULL, %s, now(), now() + interval '1 second')",
        (TENANT_ZERO_ID, ids["incident_id"], b"\x00" * 32))
    _append(operator, Event("proposal_skipped", TENANT_ZERO_ID, "system", "system:intake",
                            subject={"incident_id": ids["incident_id"],
                                     "alert_id": ids["alert_id"]},
                            payload={"reason": "cooldown", "srcip": "198.18.0.31",
                                     "agent_id": "013", "rule_id": "5763"}))
    client, token, _uid = await _signed(operator)
    html = (await client.get(f"/incidents/{ids['incident_id']}")).text
    for text in ("Status", "open", "srcip: 198.18.0.31", "Alert count", "Max level",
                 "Rule IDs", "101470", "Agent IDs", "Alert text (unverified)",
                 "Block 198.18.0.31 on reflex-test-01 (013) for 1h 00m",
                 "Unblocks automatically at block_expires_at (dispatch time + 1h 00m)"
                 " or earlier on Roll back",
                 "Not on the built-in, tenant or critical_infra allowlist",
                 "Enrichment: AbuseIPDB 87/100 (12 reports); GreyNoise malicious,"
                 " scanner[.]example",
                 "First seen by Reflex", "Single recent alert: confirm this is not your own"
                 " address", "0 alerts, 0 prior block(s) in 7 days", "0 other pending",
                 "invalid: not-an-ip", "Raw alert purged", "<summary>Raw alert</summary>",
                 "cooldown (srcip 198.18.0.31, agent 013, rule 5763)"):
        assert text in html, text
    # Newest alert first.
    assert html.index("later alert") < html.index("Brute force from x")
    digest_form = re.search(r'action="/runs/(' + UUID_RE + r')/approve".*?name="csrf_token" '
                            r'value="([^"]+)".*?name="action_digest" value="(' + HEX64_RE
                            + r')"', html, flags=re.S)
    assert digest_form is not None
    assert digest_form.group(1) == ids["run_id"] and digest_form.group(2) == token
    assert digest_form.group(3) == ids["digest"]
    assert f'action="/runs/{ids["run_id"]}/deny"' in html


async def test_incident_page_for_operator_without_approver_role(operator):
    ids = operator.insert_proposal()
    client, _token, _uid = await _signed(operator, approver=False)
    html = (await client.get(f"/incidents/{ids['incident_id']}")).text
    assert "You are not an approver for this tenant" in html
    assert "/approve" not in html and "/deny" not in html


async def test_incident_page_shows_decision_outcome(operator):
    ids = operator.insert_proposal(state="denied", approval="denied")
    client, _token, _uid = await _signed(operator)
    html = (await client.get(f"/incidents/{ids['incident_id']}")).text
    assert "Denied at 2026-01-01 00:00:00 UTC (telegram)." in html
    assert "/approve" not in html
    expired = operator.insert_proposal(srcip="198.18.0.40", state="expired", approval="expired")
    html = (await client.get(f"/incidents/{expired['incident_id']}")).text
    assert "Expired: no action taken." in html


async def test_incident_page_history_and_other_pending(operator):
    first = operator.insert_proposal(srcip="198.18.0.50", alerts=2)
    operator.insert_proposal(srcip="198.18.0.51")
    client, _token, _uid = await _signed(operator)
    html = (await client.get(f"/incidents/{first['incident_id']}")).text
    assert "1 alerts, 0 prior block(s) in 7 days" in html
    assert "1 other pending" in html
    assert "Single recent alert" not in html  # two alerts in the incident


async def test_run_page_fields_history_and_rollback_form(operator):
    ids = operator.insert_proposal(state="active", approval="approved",
                                   affected_agents=("013",))
    _append(operator, Event("block_expiry_triggered", TENANT_ZERO_ID, "system",
                            "system:block_expiry", subject={"run_id": ids["run_id"]},
                            payload={"block_expires_at": "2099-01-01T00:00:00.000000Z"}))
    client, token, _uid = await _signed(operator)
    html = (await client.get(f"/runs/{ids['run_id']}")).text
    for text in ("active", "Action agent_name", "reflex-test-01", "Action srcip",
                 "198.18.0.10", "Action block_duration_s", "3600", ids["digest"],
                 "Block expires", "2099-01-01 00:00:00 UTC", "Affected agents", "013",
                 "Rollback attempts", "block_expiry_triggered", "system system:block_expiry",
                 "&#34;block_expires_at&#34;: &#34;2099-01-01T00:00:00.000000Z&#34;"):
        assert text in html, text
    assert f'action="/runs/{ids["run_id"]}/rollback"' in html
    assert csrf_from(html) == token


@pytest.mark.parametrize("state,affected,offered", [
    ("active", ("013",), True), ("callback_timeout", ("013",), True),
    ("failed", ("013",), True), ("failed", (), False), ("rollback_failed", ("013",), True),
    ("rolled_back", ("013",), False), ("dispatched", (), False),
])
async def test_rollback_form_by_state(operator, state, affected, offered):
    ids = operator.insert_proposal(state=state, approval="approved", affected_agents=affected)
    client, _token, _uid = await _signed(operator, approver=False)
    html = (await client.get(f"/runs/{ids['run_id']}")).text
    assert ("/rollback" in html) is offered


async def test_rollback_form_for_an_approver_without_operator_role(operator):
    ids = operator.insert_proposal(state="active", approval="approved", affected_agents=("013",))
    client, _token, _uid = await _signed(operator, approver=True, operator_role=False)
    assert "/rollback" in (await client.get(f"/runs/{ids['run_id']}")).text


async def test_ledger_page_without_verify_and_with_rows(operator):
    operator.append_config_changed("first entry")
    operator.append_config_changed("second entry")
    client, _token, _uid = await _signed(operator)
    html = (await client.get("/ledger")).text
    assert "No verify has run yet." in html
    assert "Current ledger head seq: 2" in html
    assert html.index("second entry") < html.index("first entry")
    assert "config_changed" in html and "cli cli:test" in html


async def test_error_pages_use_fixed_sentences(operator):
    client, _token, _uid = await _signed(operator, approver=False, operator_role=False)
    forbidden = await client.get("/pending")
    assert forbidden.status_code == 403 and "Not allowed." in forbidden.text
    assert 'href="/pending"' in forbidden.text
    missing = await client.get("/runs/7e1a0000-0000-4000-8000-00000000ffff")
    assert missing.status_code == 404 and "Not found." in missing.text
