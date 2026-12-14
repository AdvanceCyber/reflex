"""Session and sign-in hardening on the operator app (spec 5.9; QA ADV-WEB-02 to -07,
-09, -14 to -19, W-A35-05) [REQ-CISO-020, REQ-SEC-005].

AT-080 L part: the session ID rotates at sign-in and is stored only as a hash;
sign-out invalidates; unknown, wrong-password, locked and inactive sign-ins get
an identical response with a dummy argon2 verify and comparable timing;
loopback-class failures (``127.0.0.1``, ``::1`` and the configured forward
gateway) lock only the username while the 21st failure from one outside peer
gets 429; a bad ``Host`` is 400; ``next`` cannot leave the site; weak passwords
are refused by the CLI; JSON state changes without the CSRF header are 403;
the startup gateway check exits 78 on a mismatch.
"""

from __future__ import annotations

import logging
import statistics
import time
from pathlib import Path

import pytest

from conftest import REQUIRED_SITE_ENV, TEST_AGENT_NAME
from operator_support import GATEWAY, LOOPBACK, OUTSIDE, csrf_from, new_password, sha256
from reflex.web import auth

pytestmark = [pytest.mark.anyio, pytest.mark.at("AT-080")]


def _cookie(response, name: str) -> str | None:
    for header in response.headers.get_list("set-cookie"):
        if header.startswith(name + "="):
            return header.split(";", 1)[0].split("=", 1)[1]
    return None


# --------------------------------------------------------------------------
# Session ID rotation, storage, sign-out (ADV-WEB-02, -07, -09)
# --------------------------------------------------------------------------
async def test_session_id_rotates_at_every_sign_in(operator):
    user_id, password = operator.create_user("alice")
    client = await operator.client()
    first = _cookie(await operator.submit_login(client, "alice", password), auth.SESSION_COOKIE)
    second = _cookie(await operator.submit_login(client, "alice", password),
                     auth.SESSION_COOKIE)
    assert first and second and first != second
    rows = operator.sessions(user_id)
    assert len(rows) == 2
    # Signing in over a live session revokes the session the browser presented.
    assert rows[0][3] is not None and rows[1][3] is None
    stale = await operator.client()
    stale.cookies.set(auth.SESSION_COOKIE, first)
    assert (await stale.get("/pending")).status_code == 303


async def test_database_holds_only_hashes_of_session_and_csrf(operator):
    user_id, password = operator.create_user("alice")
    client = await operator.client()
    response = await operator.submit_login(client, "alice", password)
    raw = _cookie(response, auth.SESSION_COOKIE)
    token = csrf_from((await client.get("/pending")).text)
    rows = operator.query("SELECT session_hash, csrf_hash, s::text FROM reflex.sessions s"
                          " WHERE user_id = %s", (user_id,))
    assert len(rows) == 1
    session_hash, csrf_hash, text = rows[0]
    assert bytes(session_hash) == sha256(raw)
    assert bytes(csrf_hash) == sha256(token)
    assert raw not in text and token not in text


async def test_session_fixation_value_is_not_adopted(operator):
    _uid, password = operator.create_user("alice")
    mallory_id, mallory_pw = operator.create_user("mallory")
    planted_client = await operator.client()
    await operator.submit_login(planted_client, "mallory", mallory_pw)
    planted = planted_client.cookies.get(auth.SESSION_COOKIE)
    for chosen in ("attacker-chosen-value", planted):
        victim = await operator.client()
        victim.cookies.set(auth.SESSION_COOKIE, chosen)
        response = await operator.submit_login(victim, "alice", password)
        assigned = _cookie(response, auth.SESSION_COOKIE)
        assert assigned and assigned != chosen
    # The planted (real) session became invalid when the victim signed in over it.
    assert operator.sessions(mallory_id)[0][3] is not None
    assert (await planted_client.get("/pending")).status_code == 303


async def test_logout_invalidates_and_old_csrf_is_refused(operator):
    _uid, password = operator.create_user("alice")
    client, token = await operator.signed_in("alice", password)
    old_cookie = client.cookies.get(auth.SESSION_COOKIE)
    response = await client.post("/logout", data={"csrf_token": token})
    assert response.status_code == 303 and response.headers["location"] == "/login"
    assert any(h.startswith(f"{auth.SESSION_COOKIE}=;") and "Max-Age=0" in h
               for h in response.headers.get_list("set-cookie"))
    reuse = await operator.client()
    reuse.cookies.set(auth.SESSION_COOKIE, old_cookie)
    assert (await reuse.get("/pending")).status_code == 303
    # The earlier signed-out session's CSRF token is refused for a new session.
    fresh, _fresh_token = await operator.signed_in("alice", password)
    assert (await fresh.post("/api/v1/ledger/verify",
                             headers={"X-Reflex-CSRF": token})).status_code == 403
    assert (await fresh.post("/logout", data={"csrf_token": token})).status_code == 403


async def test_csrf_token_of_another_session_is_refused(operator):
    _a, pw_a = operator.create_user("alice")
    _b, pw_b = operator.create_user("bob1")
    alice, alice_token = await operator.signed_in("alice", pw_a)
    bob, bob_token = await operator.signed_in("bob1", pw_b)
    assert alice_token != bob_token
    assert (await alice.post("/logout", data={"csrf_token": bob_token})).status_code == 403
    assert (await alice.post("/api/v1/ledger/verify",
                             headers={"X-Reflex-CSRF": bob_token})).status_code == 403
    assert (await alice.get("/pending")).status_code == 200


async def test_csrf_only_in_cookie_or_query_is_refused(operator):
    """ADV-WEB-03: the double-submit shape and the query string carry no authority."""
    _uid, password = operator.create_user("alice")
    client, token = await operator.signed_in("alice", password)
    client.cookies.set("csrf_token", token)
    assert (await client.post("/logout", data={})).status_code == 403
    assert (await client.post(f"/logout?csrf_token={token}", data={})).status_code == 403
    assert (await client.post(f"/api/v1/ledger/verify?csrf_token={token}")).status_code == 403
    assert operator.setting("verify_requested_at") is None
    assert (await client.get("/pending")).status_code == 200


async def test_json_state_change_without_csrf_header_is_403(operator):
    """ADV-WEB-04, W-A35-05: a stolen cookie without the CSRF token cannot change state."""
    _uid, password = operator.create_user("alice")
    client, _token = await operator.signed_in("alice", password)
    response = await client.post("/api/v1/ledger/verify")
    assert response.status_code == 403 and response.json() == {"error": "forbidden"}
    assert operator.setting("verify_requested_at") is None


# --------------------------------------------------------------------------
# Sign-in token (ADV-WEB-05)
# --------------------------------------------------------------------------
async def test_sign_in_token_faults_are_403(operator):
    _uid, password = operator.create_user("alice")
    secret = operator.ctx.session_secret
    now = time.time()

    async def attempt(cookie: str | None, token: str) -> int:
        client = await operator.client()
        if cookie is not None:
            client.cookies.set(auth.LOGIN_COOKIE, cookie, path="/login")
        response = await client.post("/login", data={"username": "alice", "password": password,
                                                     "login_csrf": token})
        return response.status_code

    nonce, token = auth.new_login_token(secret, now=now)
    assert await attempt(None, token) == 403  # no reflex_op_login cookie
    other_nonce, _other = auth.new_login_token(secret, now=now)
    assert await attempt(other_nonce, token) == 403  # mismatched n
    n, iat, mac = token.split(".")
    tampered = f"{n}.{iat}.{('A' if mac[0] != 'A' else 'B')}{mac[1:]}"
    assert await attempt(nonce, tampered) == 403  # tampered HMAC
    old_nonce, old_token = auth.new_login_token(secret, now=now - 601)
    assert await attempt(old_nonce, old_token) == 403  # iat older than 600 s
    assert await attempt(nonce, token) == 303  # control: the valid pair signs in
    assert operator.query("SELECT failed_login_count FROM reflex.users")[0][0] == 0


# --------------------------------------------------------------------------
# Identical failures, dummy verify, timing (ADV-WEB-15)
# --------------------------------------------------------------------------
async def test_unknown_wrong_locked_and_inactive_are_identical(operator):
    _uid, password = operator.create_user("alice")
    operator.create_user("lockd", password=new_password())
    operator.execute("UPDATE reflex.users SET locked_until = now() + interval '10 minutes'"
                     " WHERE username = 'lockd'")
    _iid, inactive_pw = operator.create_user("gone1", active=False)
    client = await operator.client()
    before = operator.ctx.verifier.dummy_verifies
    responses = [
        await operator.submit_login(client, "nobody", password),
        await operator.submit_login(client, "alice", password + "x"),
        await operator.submit_login(client, "lockd", password),
        await operator.submit_login(client, "gone1", inactive_pw),
    ]
    assert {r.status_code for r in responses} == {401}
    bodies = {r.text for r in responses}
    assert len(bodies) == 1 and "Invalid credentials." in bodies.pop()
    assert operator.ctx.verifier.dummy_verifies - before == 3  # unknown, locked, inactive
    assert all(_cookie(r, auth.SESSION_COOKIE) is None for r in responses)


async def test_unknown_user_timing_matches_wrong_password(operator):
    _uid, password = operator.create_user("alice")
    client = await operator.client()

    async def timed(username: str) -> float:
        _page, token = await operator.login_page(client)
        start = time.perf_counter()
        response = await operator.submit_login(client, username, password + "x", token=token)
        elapsed = time.perf_counter() - start
        assert response.status_code == 401
        return elapsed

    unknown, wrong = [], []
    for i in range(12):
        unknown.append(await timed(f"nobody{i}"))
        wrong.append(await timed("alice"))
        operator.execute("UPDATE reflex.users SET failed_login_count = 0,"
                         " failed_window_started_at = NULL, locked_until = NULL")

    def p95(values: list[float]) -> float:
        return statistics.quantiles(values, n=20)[-1]

    assert abs(p95(unknown) - p95(wrong)) < 0.050, (p95(unknown), p95(wrong))


# --------------------------------------------------------------------------
# Lockout and throttles (ADV-WEB-14, ADV-WEB-16, A-44)
# --------------------------------------------------------------------------
@pytest.mark.at("AT-025")
async def test_five_failures_lock_the_username_for_15_minutes(operator, cli):
    _uid, password = operator.create_user("alice")
    client = await operator.client()
    for _ in range(5):
        assert (await operator.submit_login(client, "alice", "wrong-" + password)
                ).status_code == 401
    locked = operator.query("SELECT failed_login_count, locked_until - now() > interval"
                            " '14 minutes', locked_until - now() <= interval '15 minutes'"
                            " FROM reflex.users WHERE username = 'alice'")[0]
    assert locked == (5, True, True)
    wrong = await operator.submit_login(client, "alice", "wrong-" + password)
    right = await operator.submit_login(client, "alice", password)
    assert right.status_code == 401 and right.text == wrong.text
    result = cli("user", "unlock", "alice")
    assert result.code == 0 and result.json()["changed"] is True
    assert (await operator.submit_login(client, "alice", password)).status_code == 303


async def test_failure_window_restarts_after_15_minutes(operator):
    _uid, password = operator.create_user("alice")
    client = await operator.client()
    for _ in range(4):
        await operator.submit_login(client, "alice", "wrong-" + password)
    operator.execute("UPDATE reflex.users SET failed_window_started_at = now()"
                     " - interval '15 minutes 1 second'")
    await operator.submit_login(client, "alice", "wrong-" + password)
    assert operator.query("SELECT failed_login_count, locked_until FROM reflex.users")[0] == \
        (1, None)


@pytest.mark.parametrize("peer", [LOOPBACK, "::1", GATEWAY])
async def test_loopback_class_failures_lock_only_the_username(operator, peer):
    _a, pw_a = operator.create_user("alice")
    _b, pw_b = operator.create_user("bob1")
    client = await operator.client(peer)
    for i in range(SOURCE := auth.SOURCE_FAILURE_LIMIT + 5):
        name = "alice" if i < 6 else f"nobody{i}"
        response = await operator.submit_login(client, name, "wrong-password-value")
        assert response.status_code == 401, (i, response.status_code)
    assert SOURCE > auth.SOURCE_FAILURE_LIMIT
    assert operator.ctx.throttle.count(peer) == 0
    # alice is locked; bob signs in from the same peer.
    assert (await operator.submit_login(client, "alice", pw_a)).status_code == 401
    assert (await operator.submit_login(client, "bob1", pw_b)).status_code == 303


async def test_21st_failure_from_an_outside_peer_gets_429(make_operator):
    clock = [1000.0]
    operator = await make_operator(monotonic=lambda: clock[0])
    _uid, password = operator.create_user("alice")
    client = await operator.client(OUTSIDE)
    for i in range(auth.SOURCE_FAILURE_LIMIT):
        clock[0] += 10
        response = await operator.submit_login(client, f"nobody{i}", password)
        assert response.status_code == 401
    clock[0] += 10
    limited = await operator.submit_login(client, "alice", password)
    assert limited.status_code == 429
    assert "Too many attempts. Try again later." in limited.text
    # The oldest failure was at 1010; the window is 900 s; now is 1210.
    assert limited.headers["Retry-After"] == str(1010 + 900 - 1210)
    other = await operator.client("203.0.113.51")
    assert (await operator.submit_login(other, "alice", password)).status_code == 303
    clock[0] = 1010 + 900  # the oldest failure leaves the window
    assert (await operator.submit_login(client, "alice", password)).status_code == 303


async def test_forwarded_headers_do_not_choose_the_bucket(make_operator):
    operator = await make_operator()
    client = await operator.client(OUTSIDE)
    for i in range(3):
        _page, token = await operator.login_page(client)
        await client.post("/login", data={"username": f"x{i}", "password": "p",
                                          "login_csrf": token},
                          headers={"X-Forwarded-For": LOOPBACK, "X-Real-IP": LOOPBACK,
                                   "Forwarded": f"for={LOOPBACK}"})
    assert operator.ctx.throttle.count(OUTSIDE) == 3
    assert operator.ctx.throttle.count(LOOPBACK) == 0


# --------------------------------------------------------------------------
# Host check (ADV-WEB-17)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("host", ["evil.example", "100.64.0.10:8472", "localhost:8473",
                                  "127.0.0.1:8472.evil.example", "127.0.0.1"])
async def test_bad_host_is_400(operator, host):
    client = await operator.client()
    for path in ("/login", "/livez", "/pending"):
        response = await client.get(path, headers={"Host": host})
        assert response.status_code == 400, (host, path)
        assert "Bad request." in response.text and host not in response.text


async def test_missing_host_is_400_and_healthcheck_host_passes(operator):
    sent: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
             "method": "GET", "scheme": "http", "path": "/login", "raw_path": b"/login",
             "query_string": b"", "headers": [], "client": (LOOPBACK, 5555),
             "server": ("127.0.0.1", 8472), "root_path": ""}
    await operator.app(scope, receive, send)
    assert sent[0]["status"] == 400
    client = await operator.client()
    live = await client.get("/livez", headers={"Host": "localhost:8472"})
    assert (live.status_code, live.json()) == (200, {"status": "live"})


# --------------------------------------------------------------------------
# next (ADV-WEB-18)
# --------------------------------------------------------------------------
@pytest.mark.parametrize("next_value,expected", [
    ("//evil.example", "/"), ("/\\evil.example", "/"), ("https://evil.example", "/"),
    ("/%2f/evil", "/"), ("/%5cevil.example", "/"), ("/" + "a" * 512, "/"),
    ("/incidents/x", "/incidents/x"),
    ("", "/pending"), (None, "/pending"),
])
async def test_next_redirect_rule(operator, next_value, expected):
    _uid, password = operator.create_user("alice")
    client = await operator.client()
    response = await operator.submit_login(client, "alice", password, next_value=next_value)
    assert response.status_code == 303
    assert response.headers["location"] == expected


def test_next_rule_unit():
    assert auth.safe_next("/%2f/evil") is None
    assert auth.safe_next("/runs/%7Bid%7D") == "/runs/%7Bid%7D"
    assert auth.landing("//evil.example") == "/"
    assert auth.landing("/" + "b" * 511) == "/" + "b" * 511
    assert auth.landing("/" + "b" * 512) == "/"


# --------------------------------------------------------------------------
# Password policy through the CLI (ADV-WEB-19)
# --------------------------------------------------------------------------
@pytest.mark.at("AT-025")
def test_password_policy_and_argon2id_parameters(cli):
    from reflex.cli.commands.user import common_passwords

    short = "a1B2c3D4e5F6g7"
    assert len(short) == 14
    rejected = cli("user", "create", "carol", passwords=[short, short])
    assert rejected.code != 0 and rejected.error()["error"] == "password_too_short"
    common = next(p for p in sorted(common_passwords()) if len(p) >= 15)
    mixed = common.swapcase() if common.swapcase() != common else common.upper()
    rejected = cli("user", "create", "carol", passwords=[mixed, mixed])
    assert rejected.code != 0 and rejected.error()["error"] == "password_common"
    good = new_password()
    accepted = cli("user", "create", "carol", "--operator", passwords=[good, good])
    assert accepted.code == 0
    stored = cli.query("SELECT password_hash FROM reflex.users WHERE username = 'carol'")[0][0]
    assert stored.startswith("$argon2id$") and "m=65536,t=3,p=4" in stored


async def test_overlong_password_is_400_without_echo(operator):
    operator.create_user("alice")
    client = await operator.client()
    marker = "Z9" * 5000
    response = await operator.submit_login(client, "alice", marker)
    assert response.status_code in (400, 413)
    assert "Z9Z9" not in response.text
    assert operator.query("SELECT failed_login_count FROM reflex.users")[0][0] == 0


# --------------------------------------------------------------------------
# Startup gateway check (5.9.4 step 2, A-44)
# --------------------------------------------------------------------------
ROUTE_HEADER = ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU"
                "\tWindow\tIRTT\n")


def _route_file(tmp_path: Path, gateway_hex: str) -> Path:
    path = tmp_path / "route"
    path.write_text(ROUTE_HEADER
                    + f"eth0\t00000000\t{gateway_hex}\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
                    + "eth0\t0048F70A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n",
                    encoding="ascii")
    return path


def test_default_gateway_parsing(tmp_path):
    import ipaddress

    path = _route_file(tmp_path, "0148F70A")  # 10.247.72.1, little-endian
    assert auth.default_gateway(path) == ipaddress.IPv4Address(GATEWAY)
    auth.check_forward_gateway(ipaddress.IPv4Address(GATEWAY), path)
    with pytest.raises(auth.GatewayMismatch):
        auth.check_forward_gateway(ipaddress.IPv4Address(GATEWAY),
                                   _route_file(tmp_path, "0100A8C0"))  # 192.168.0.1
    with pytest.raises(auth.GatewayMismatch):
        auth.check_forward_gateway(ipaddress.IPv4Address(GATEWAY), tmp_path / "absent")


def _startup_env(tmp_path: Path, monkeypatch, session_secret: str) -> None:
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "db_app_password").write_text(new_password() + "\n")
    (secrets_dir / "session_secret").write_text(session_secret + "\n")
    for name in list(__import__("os").environ):
        if name.startswith("REFLEX_"):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("REFLEX_SECRETS_DIR", str(secrets_dir))
    monkeypatch.setenv("REFLEX_TEST_AGENT_NAME", TEST_AGENT_NAME)
    monkeypatch.setenv("REFLEX_OPERATOR_FORWARD_GATEWAY", GATEWAY)
    for name, value in REQUIRED_SITE_ENV.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr("reflex.web.operator_app.logs.configure", lambda *a, **k: None)


def test_startup_exits_78_on_gateway_mismatch(tmp_path, monkeypatch, caplog):
    import secrets as _secrets

    from reflex.web import operator_app

    _startup_env(tmp_path, monkeypatch, _secrets.token_urlsafe(32))
    monkeypatch.setattr(auth, "PROC_NET_ROUTE", _route_file(tmp_path, "0100A8C0"))
    caplog.set_level(logging.INFO)
    with pytest.raises(SystemExit) as exc:
        operator_app.build_from_env()
    assert exc.value.code == 78
    assert any(getattr(r, "event", "") == "operator_gateway_mismatch" for r in caplog.records)


def test_startup_passes_gateway_check_with_the_configured_gateway(tmp_path, monkeypatch):
    import secrets as _secrets

    from reflex.web import operator_app

    _startup_env(tmp_path, monkeypatch, _secrets.token_urlsafe(32))
    monkeypatch.setattr(auth, "PROC_NET_ROUTE", _route_file(tmp_path, "0148F70A"))
    app = operator_app.build_from_env()
    assert app.state.operator.settings.operator_forward_gateway.compressed == GATEWAY


def test_startup_exits_78_on_a_malformed_session_secret(tmp_path, monkeypatch):
    from reflex.web import operator_app

    _startup_env(tmp_path, monkeypatch, "too-short")
    monkeypatch.setattr(auth, "PROC_NET_ROUTE", _route_file(tmp_path, "0148F70A"))
    with pytest.raises(SystemExit) as exc:
        operator_app.build_from_env()
    assert exc.value.code == 78
