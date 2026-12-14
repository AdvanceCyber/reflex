"""Authentication and role checks of the operator app (spec 5.9, 5.10.1, 5.10.4, 5.11;
QA ADV-WEB-01, -06, -08 to -14, -23) [REQ-SEC-005, REQ-SEC-006, REQ-UI-002,
REQ-APR-002, REQ-DATA-002].

AT-025 part (WP-09): cookie flags, idle and absolute expiry, sign-out and
``session revoke-all``, CSRF, live role removal, the role x route matrix of the
GET pages and the operator API, cross-tenant page access, and no state change
by GET. Lockout and the ``$argon2id$`` checks live in
``test_session_hardening.py`` (tagged AT-025 too).

Cases that need a later WP carry its marker (spec 14.1, 13.5): the approve and
deny form rows and the cross-tenant decision ``wp13``, the engine route rows
``wp15``, the rollback form rows ``wp16``; they run at WP-16, where AT-025 is
"(full)".
"""

from __future__ import annotations

import pytest

from operator_support import csrf_from
from reflex.constants import TENANT_ZERO_ID
from reflex.web import auth

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-025")]


# --------------------------------------------------------------------------
# Cookie flags (ADV-WEB-09)
# --------------------------------------------------------------------------
async def test_cookie_flags(operator):
    _uid, password = operator.create_user("alice")
    client = await operator.client()
    page = await client.get("/login")
    login = [h for h in page.headers.get_list("set-cookie")
             if h.startswith(auth.LOGIN_COOKIE + "=")]
    assert len(login) == 1
    assert login[0].split("; ")[1:] == ["HttpOnly", "Path=/login", "SameSite=Strict"]
    response = await operator.submit_login(client, "alice", password)
    session = [h for h in response.headers.get_list("set-cookie")
               if h.startswith(auth.SESSION_COOKIE + "=")]
    assert len(session) == 1
    name_value, *attrs = session[0].split("; ")
    assert len(name_value.split("=", 1)[1]) == 43  # token_urlsafe(32): 256 bits
    assert attrs == ["HttpOnly", "Path=/", "SameSite=Strict"]
    lowered = session[0].lower()
    assert "secure" not in lowered and "domain" not in lowered and "max-age" not in lowered


# --------------------------------------------------------------------------
# Expiry (ADV-WEB-08)
# --------------------------------------------------------------------------
async def test_idle_expiry_and_activity_extension(operator):
    user_id, password = operator.create_user("alice")
    client, _token = await operator.signed_in("alice", password)
    operator.execute("UPDATE reflex.sessions SET last_seen_at = now() - interval '29 minutes'"
                     " WHERE user_id = %s", (user_id,))
    assert (await client.get("/pending")).status_code == 200
    extended = operator.query("SELECT now() - last_seen_at < interval '1 minute'"
                              " FROM reflex.sessions WHERE user_id = %s", (user_id,))[0][0]
    assert extended is True
    operator.execute("UPDATE reflex.sessions SET last_seen_at = now()"
                     " - interval '30 minutes 1 second' WHERE user_id = %s", (user_id,))
    response = await client.get("/pending")
    assert response.status_code == 303 and response.headers["location"].startswith("/login")


async def test_absolute_expiry_despite_activity(operator):
    user_id, password = operator.create_user("alice")
    client, _token = await operator.signed_in("alice", password)
    lifetime = operator.query("SELECT absolute_expires_at - created_at FROM reflex.sessions"
                              " WHERE user_id = %s", (user_id,))[0][0]
    assert lifetime.total_seconds() == 12 * 3600
    operator.execute("UPDATE reflex.sessions SET created_at = now() - interval '12 hours"
                     " 1 second', absolute_expires_at = now() - interval '1 second',"
                     " last_seen_at = now() WHERE user_id = %s", (user_id,))
    assert (await client.get("/pending")).status_code == 303


# --------------------------------------------------------------------------
# Sign-out and revoke-all (ADV-WEB-23)
# --------------------------------------------------------------------------
async def test_sign_out_then_old_cookie_redirects(operator):
    _uid, password = operator.create_user("alice")
    client, token = await operator.signed_in("alice", password)
    old = client.cookies.get(auth.SESSION_COOKIE)
    assert (await client.post("/logout", data={"csrf_token": token})).status_code == 303
    replay = await operator.client()
    replay.cookies.set(auth.SESSION_COOKIE, old)
    response = await replay.get("/incidents/7e1a0000-0000-4000-8000-00000000ffff")
    assert response.status_code == 303 and response.headers["location"].startswith("/login")


async def test_session_revoke_all(operator, cli):
    _a, pw_a = operator.create_user("alice")
    _b, pw_b = operator.create_user("bob1")
    alice, _ = await operator.signed_in("alice", pw_a)
    bob, _ = await operator.signed_in("bob1", pw_b)
    result = cli("session", "revoke-all")
    assert result.code == 0 and result.json()["revoked"] == 2
    for client in (alice, bob):
        assert (await client.get("/pending")).status_code == 303
        assert (await client.get("/api/v1/status")).status_code == 401
    changes = cli.config_changes()
    assert changes[-1][2]["setting"] == "sessions"
    assert (changes[-1][2]["old"], changes[-1][2]["new"]) == ("open", "revoked")


# --------------------------------------------------------------------------
# CSRF and GET state changes (ADV-WEB-01 for the WP-09 forms, ADV-WEB-06)
# --------------------------------------------------------------------------
async def test_logout_without_csrf_is_403_and_keeps_the_session(operator):
    user_id, password = operator.create_user("alice")
    client, _token = await operator.signed_in("alice", password)
    assert (await client.post("/logout", data={})).status_code == 403
    assert (await client.post("/logout", data={"csrf_token": "x" * 43})).status_code == 403
    assert operator.sessions(user_id)[-1][3] is None
    assert (await client.get("/pending")).status_code == 200


async def test_state_change_by_get_has_no_effect(operator):
    user_id, password = operator.create_user("alice", approver_of=(TENANT_ZERO_ID,))
    ids = operator.insert_proposal()
    client, _token = await operator.signed_in("alice", password)
    for path in ("/logout", f"/runs/{ids['run_id']}/approve", f"/runs/{ids['run_id']}/deny",
                 f"/runs/{ids['run_id']}/rollback"):
        response = await client.get(path)
        assert response.status_code in (404, 405), path
    assert operator.sessions(user_id)[-1][3] is None
    assert operator.query("SELECT state FROM reflex.runs")[0][0] == "proposed"
    assert operator.query("SELECT count(*) FROM reflex.decisions")[0][0] == 0


# --------------------------------------------------------------------------
# Live role removal (ADV-WEB-10)
# --------------------------------------------------------------------------
async def test_role_removed_mid_session_refuses_the_next_request(operator):
    user_id, password = operator.create_user("alice", approver_of=(TENANT_ZERO_ID,))
    ids = operator.insert_proposal()
    client, _token = await operator.signed_in("alice", password)
    assert (await client.get("/ledger")).status_code == 200
    page = await client.get(f"/incidents/{ids['incident_id']}")
    assert page.status_code == 200 and 'action="/runs/' in page.text
    old_cookie = client.cookies.get(auth.SESSION_COOKIE)

    operator.revoke_operator(user_id)
    refused = await client.get("/ledger")
    assert refused.status_code == 403
    # roles_version changed: the old row is revoked and a new cookie issued.
    new_cookie = client.cookies.get(auth.SESSION_COOKIE)
    assert new_cookie and new_cookie != old_cookie
    assert (await client.get("/api/v1/status")).status_code == 403

    operator.deactivate_approver(user_id)
    assert (await client.get(f"/incidents/{ids['incident_id']}")).status_code == 403
    assert (await client.get("/pending")).status_code == 403
    replay = await operator.client()
    replay.cookies.set(auth.SESSION_COOKIE, old_cookie)
    assert (await replay.get("/pending")).status_code == 303


async def test_rotated_session_keeps_absolute_expiry_and_new_csrf(operator):
    user_id, password = operator.create_user("alice", approver_of=(TENANT_ZERO_ID,))
    client, old_token = await operator.signed_in("alice", password)
    first = operator.query("SELECT absolute_expires_at FROM reflex.sessions WHERE user_id = %s",
                           (user_id,))[0][0]
    operator.bump_roles(user_id)
    page = await client.get("/pending")
    assert page.status_code == 200
    new_token = csrf_from(page.text)
    assert new_token != old_token
    rows = operator.query("SELECT absolute_expires_at, revoked_at FROM reflex.sessions"
                          " WHERE user_id = %s ORDER BY created_at", (user_id,))
    assert len(rows) == 2 and rows[0][1] is not None and rows[1][1] is None
    assert rows[1][0] == first
    assert (await client.post("/logout", data={"csrf_token": old_token})).status_code == 403
    assert (await client.post("/logout", data={"csrf_token": new_token})).status_code == 303


# --------------------------------------------------------------------------
# Role x route matrix for the WP-09 routes (ADV-WEB-13, 5.10.1, 5.8.1, 5.11)
# --------------------------------------------------------------------------
PERSONAS = ("anonymous", "operator", "approver", "both", "other_tenant_approver", "no_role")


async def _persona_clients(operator):
    other = operator.other_tenant()
    specs = {
        "operator": {"operator": True},
        "approver": {"operator": False, "approver_of": (TENANT_ZERO_ID,)},
        "both": {"operator": True, "approver_of": (TENANT_ZERO_ID,)},
        "other_tenant_approver": {"operator": False, "approver_of": (other,)},
        "no_role": {"operator": False},
    }
    clients = {"anonymous": (await operator.client(), None)}
    for name, options in specs.items():
        username = name.replace("_", "")[:20]
        _uid, password = operator.create_user(username, **options)
        clients[name] = await operator.signed_in(username, password)
    return clients


EXPECTED = {
    # route: {persona: status}
    "GET /": {"anonymous": 303, "operator": 303, "approver": 303, "both": 303,
              "other_tenant_approver": 303, "no_role": 303},
    "GET /pending": {"anonymous": 303, "operator": 200, "approver": 200, "both": 200,
                     "other_tenant_approver": 200, "no_role": 403},
    "GET /incidents/{incident}": {"anonymous": 303, "operator": 200, "approver": 200,
                                  "both": 200, "other_tenant_approver": 403, "no_role": 403},
    "GET /incidents/{unknown}": {"anonymous": 303, "operator": 404, "approver": 404,
                                 "both": 404, "other_tenant_approver": 404, "no_role": 404},
    "GET /runs/{run}": {"anonymous": 303, "operator": 200, "approver": 200, "both": 200,
                        "other_tenant_approver": 403, "no_role": 403},
    "GET /runs/{unknown}": {"anonymous": 303, "operator": 404, "approver": 404, "both": 404,
                            "other_tenant_approver": 404, "no_role": 404},
    "GET /ledger": {"anonymous": 303, "operator": 200, "approver": 403, "both": 200,
                    "other_tenant_approver": 403, "no_role": 403},
    "GET /api/v1/status": {"anonymous": 401, "operator": 200, "approver": 403, "both": 200,
                           "other_tenant_approver": 403, "no_role": 403},
    "GET /api/v1/ledger/verify": {"anonymous": 401, "operator": 200, "approver": 403,
                                  "both": 200, "other_tenant_approver": 403, "no_role": 403},
    # "operator" queues the verify first; "both" asks again inside 10 min (5.11).
    "POST /api/v1/ledger/verify": {"anonymous": 401, "operator": 202, "approver": 403,
                                   "both": 429, "other_tenant_approver": 403, "no_role": 403},
    "GET /login": {p: 200 for p in PERSONAS},
    "GET /livez": {p: 200 for p in PERSONAS},
    "GET /static/reflex.css": {p: 200 for p in PERSONAS},
    "POST /api/v1/intake/wazuh": {p: 404 for p in PERSONAS},
    "POST /api/engine/claim": {p: 404 for p in PERSONAS},
    "POST /api/engine/callback": {p: 404 for p in PERSONAS},
}


async def test_role_route_matrix_has_no_mismatch(operator):
    ids = operator.insert_proposal()
    clients = await _persona_clients(operator)
    values = {"incident": ids["incident_id"], "run": ids["run_id"],
              "unknown": "7e1a0000-0000-4000-8000-00000000ffff"}
    mismatches = []
    for route, by_persona in EXPECTED.items():
        method, template = route.split(" ", 1)
        path = template.format(**values)
        for persona in PERSONAS:
            client, token = clients[persona]
            headers = {"X-Reflex-CSRF": token} if token else {}
            response = await client.request(method, path, headers=headers)
            if response.status_code != by_persona[persona]:
                mismatches.append((route, persona, response.status_code))
    assert mismatches == []


async def test_pages_list_only_rows_of_the_users_tenants(operator):
    other = operator.other_tenant()
    mine = operator.insert_proposal(srcip="198.18.0.11")
    theirs = operator.insert_proposal(tenant=other, srcip="198.18.0.12")
    _uid, password = operator.create_user("bapprover", operator=False, approver_of=(other,))
    client, _token = await operator.signed_in("bapprover", password)
    pending = await client.get("/pending")
    assert theirs["incident_id"] in pending.text and mine["incident_id"] not in pending.text
    assert (await client.get(f"/runs/{mine['run_id']}")).status_code == 403
    assert (await client.get(f"/incidents/{mine['incident_id']}")).status_code == 403
    assert (await client.get(f"/runs/{theirs['run_id']}")).status_code == 200
    _oid, op_pw = operator.create_user("bop", operator_of=(other,))
    op_client, _ = await operator.signed_in("bop", op_pw)
    operator.append_config_changed("tenant zero entry")
    operator.append_config_changed("tenant b entry", tenant=other)
    ledger = await op_client.get("/ledger")
    assert "tenant b entry" in ledger.text and "tenant zero entry" not in ledger.text


async def test_malformed_ids_are_404(operator):
    _uid, password = operator.create_user("alice")
    client, _token = await operator.signed_in("alice", password)
    for path in ("/incidents/not-a-uuid", "/runs/1%20OR%201=1", "/runs/"):
        assert (await client.get(path)).status_code == 404, path


# --------------------------------------------------------------------------
# Decision forms (5.10.4): need the decisions service of WP-13 / WP-16
# --------------------------------------------------------------------------
async def _decision_counts(operator) -> tuple[int, int, str]:
    decisions = operator.query("SELECT count(*) FROM reflex.decisions")[0][0]
    ledger = operator.query("SELECT count(*) FROM reflex.ledger")[0][0]
    state = operator.query("SELECT state FROM reflex.runs ORDER BY created_at LIMIT 1")[0][0]
    return decisions, ledger, state


@pytest.mark.wp13
async def test_approve_and_deny_without_csrf_are_403_without_effect(operator):
    _uid, password = operator.create_user("alice", approver_of=(TENANT_ZERO_ID,))
    ids = operator.insert_proposal()
    client, _token = await operator.signed_in("alice", password)
    before = await _decision_counts(operator)
    for action, data in (("approve", {"action_digest": ids["digest"]}), ("deny", {})):
        response = await client.post(f"/runs/{ids['run_id']}/{action}", data=data)
        assert response.status_code == 403
    assert await _decision_counts(operator) == before


@pytest.mark.wp13
async def test_operator_without_approver_role_is_refused_and_ledgered(operator):
    user_id, password = operator.create_user("alice")
    ids = operator.insert_proposal()
    client, token = await operator.signed_in("alice", password)
    response = await client.post(f"/runs/{ids['run_id']}/approve",
                                 data={"csrf_token": token, "action_digest": ids["digest"]})
    assert response.status_code == 403
    rows = operator.query(
        "SELECT payload FROM reflex.ledger WHERE event_type = 'decision_refused'")
    assert len(rows) == 1
    assert rows[0][0]["reason"] == "not_approver" and rows[0][0]["channel"] == "reflex"
    assert rows[0][0]["presented_identifier"] == f"user:{user_id}"
    assert operator.query("SELECT state FROM reflex.runs")[0][0] == "proposed"


@pytest.mark.wp13
async def test_cross_tenant_approve_is_refused_and_ledgered(operator):
    other = operator.other_tenant()
    ids = operator.insert_proposal()
    _uid, password = operator.create_user("bapprover", operator=False, approver_of=(other,))
    client, token = await operator.signed_in("bapprover", password)
    response = await client.post(f"/runs/{ids['run_id']}/approve",
                                 data={"csrf_token": token, "action_digest": ids["digest"]})
    assert response.status_code == 403
    reasons = [r[0]["reason"] for r in operator.query(
        "SELECT payload FROM reflex.ledger WHERE event_type = 'decision_refused'")]
    assert reasons == ["not_approver"]
    assert operator.query("SELECT state FROM reflex.runs")[0][0] == "proposed"


@pytest.mark.wp16
async def test_rollback_without_csrf_or_role_is_refused(operator):
    other = operator.other_tenant()
    ids = operator.insert_proposal(state="active", approval="approved",
                                   affected_agents=("013",))
    _uid, password = operator.create_user("alice", approver_of=(TENANT_ZERO_ID,))
    client, _token = await operator.signed_in("alice", password)
    assert (await client.post(f"/runs/{ids['run_id']}/rollback", data={})).status_code == 403
    _bid, b_pw = operator.create_user("bapprover", operator=False, approver_of=(other,))
    b_client, b_token = await operator.signed_in("bapprover", b_pw)
    response = await b_client.post(f"/runs/{ids['run_id']}/rollback",
                                   data={"csrf_token": b_token})
    assert response.status_code == 403
    refused = operator.query("SELECT payload FROM reflex.ledger"
                             " WHERE event_type = 'decision_refused'")
    assert [(r[0]["decision"], r[0]["reason"]) for r in refused] == [("rollback",
                                                                      "not_approver")]
    assert operator.query("SELECT state FROM reflex.runs")[0][0] == "active"


@pytest.mark.wp16
@pytest.mark.parametrize(("role", "kw"), [
    ("approver", {"operator": False, "approver_of": (TENANT_ZERO_ID,)}),
    ("operator", {"operator": True}),
])
async def test_rollback_by_approver_or_operator_of_the_tenant_is_accepted(operator, role, kw):
    """5.10.4 role rows: approver or operator of the run's tenant → T12, 303."""
    ids = operator.insert_proposal(state="active", approval="approved",
                                   affected_agents=("013",))
    user_id, password = operator.create_user("alice", **kw)
    client, token = await operator.signed_in("alice", password)
    response = await client.post(f"/runs/{ids['run_id']}/rollback", data={"csrf_token": token})
    assert (response.status_code, response.headers["location"]) == (303,
                                                                    f"/runs/{ids['run_id']}")
    assert operator.query("SELECT state, rollback_cycle, rollback_attempts FROM reflex.runs"
                          ) == [("rollback_pending", 1, 0)]
    (actor_type, actor_id, payload), = operator.query(
        "SELECT actor_type, actor_id, payload FROM reflex.ledger"
        " WHERE event_type = 'rollback_requested'")
    assert (actor_type, actor_id) == ("user", f"user:{user_id}")
    assert payload == {"requested_by_type": "user", "requested_by_id": user_id,
                       "channel": "reflex", "from_state": "active"}
    rows = operator.query("SELECT decision, outcome, channel, reflex_user_id::text,"
                          " presented_identifier, approver_id IS NOT NULL FROM reflex.decisions")
    assert rows == [("rollback", "accepted", "reflex", user_id, f"user:{user_id}",
                     role == "approver")]


@pytest.mark.wp16
async def test_rollback_in_a_state_without_rollback_is_409_invalid_state(operator):
    ids = operator.insert_proposal()  # proposed
    user_id, password = operator.create_user("alice", approver_of=(TENANT_ZERO_ID,))
    client, token = await operator.signed_in("alice", password)
    response = await client.post(f"/runs/{ids['run_id']}/rollback", data={"csrf_token": token})
    assert response.status_code == 409
    assert "Rollback is not available in state proposed." in response.text
    (payload,) = [r[0] for r in operator.query(
        "SELECT payload FROM reflex.ledger WHERE event_type = 'decision_refused'")]
    assert (payload["decision"], payload["reason"], payload["channel"],
            payload["presented_identifier"]) == ("rollback", "invalid_state", "reflex",
                                                 f"user:{user_id}")
    assert operator.query("SELECT state FROM reflex.runs")[0][0] == "proposed"


@pytest.mark.wp16
async def test_second_rollback_press_is_refused_invalid_state_a51(operator):
    ids = operator.insert_proposal(state="callback_timeout", approval="approved")
    _uid, password = operator.create_user("alice", approver_of=(TENANT_ZERO_ID,))
    client, token = await operator.signed_in("alice", password)
    first = await client.post(f"/runs/{ids['run_id']}/rollback", data={"csrf_token": token})
    second = await client.post(f"/runs/{ids['run_id']}/rollback", data={"csrf_token": token})
    assert (first.status_code, second.status_code) == (303, 409)
    assert "Rollback is not available in state rollback_pending." in second.text
    kinds = [r[0] for r in operator.query("SELECT event_type FROM reflex.ledger ORDER BY seq")]
    assert kinds == ["rollback_requested", "decision_refused"]


@pytest.mark.wp16
async def test_rollback_without_session_or_on_an_unknown_run(operator):
    ids = operator.insert_proposal(state="active", approval="approved",
                                   affected_agents=("013",))
    anonymous = await operator.client()
    assert (await anonymous.post(f"/runs/{ids['run_id']}/rollback",
                                 data={"csrf_token": "x"})).status_code == 403
    _uid, password = operator.create_user("alice", approver_of=(TENANT_ZERO_ID,))
    client, token = await operator.signed_in("alice", password)
    for path in ("/runs/not-a-uuid/rollback",
                 "/runs/7e1a0000-0000-4000-8000-0000000000bb/rollback"):
        assert (await client.post(path, data={"csrf_token": token})).status_code == 404
    assert operator.query("SELECT count(*) FROM reflex.ledger") == [(0,)]
    assert operator.query("SELECT state FROM reflex.runs")[0][0] == "active"


@pytest.mark.wp15
async def test_engine_routes_need_a_jwt_on_the_machine_port(machine):
    for path in ("/api/engine/claim", "/api/engine/callback"):
        response = await machine.client.post(path, content=b"{}")
        assert response.status_code == 401
        assert response.json() == {"error": "unauthorized"}
        assert response.headers.get("www-authenticate") == "Bearer"

