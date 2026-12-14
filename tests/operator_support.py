"""Operator-app test support (spec 13.1, WP-09).

:class:`OperatorClient` wraps an operator app backed by a fresh migrated
database: users, roles and approvers are created as the superuser, passwords
are generated at test time, and each :meth:`OperatorClient.client` call gives
an httpx client with its own cookie jar and socket peer (the ASGI ``client``),
so loopback, forward-gateway and outside peers can be told apart.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx

from reflex.constants import TENANT_ZERO_ID

BASE_URL = "http://127.0.0.1:8472"
LOOPBACK = "127.0.0.1"
GATEWAY = "10.247.72.1"
OUTSIDE = "203.0.113.50"
CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')
LOGIN_CSRF_RE = re.compile(r'name="login_csrf" value="([^"]+)"')
OTHER_TENANT_ID = "7e1a0000-0000-4000-8000-0000000000b2"


def new_password() -> str:
    """A fresh 24-character password generated at test time."""
    return secrets.token_urlsafe(18)


def csrf_from(html: str) -> str:
    found = CSRF_RE.search(html)
    if found is None:
        raise AssertionError("no csrf_token in the page")
    return found.group(1)


def login_csrf_from(html: str) -> str:
    found = LOGIN_CSRF_RE.search(html)
    if found is None:
        raise AssertionError("no login_csrf in the page")
    return found.group(1)


def sha256(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


@dataclass
class OperatorClient:
    """An operator app on a fresh database, with helpers to create users and sign in."""

    app: Any
    ctx: Any
    db: Any
    pool: Any
    stack: contextlib.AsyncExitStack = field(repr=False)
    _hashes: dict = field(default_factory=dict, repr=False)

    # -- clients -------------------------------------------------------------
    async def client(self, peer: str = LOOPBACK, base_url: str = BASE_URL) -> httpx.AsyncClient:
        transport = httpx.ASGITransport(app=self.app, client=(peer, 50123))
        client = httpx.AsyncClient(transport=transport, base_url=base_url,
                                   follow_redirects=False)
        await self.stack.enter_async_context(client)
        return client

    async def login_page(self, client: httpx.AsyncClient, next_value: str | None = None):
        params = {"next": next_value} if next_value is not None else None
        page = await client.get("/login", params=params)
        assert page.status_code == 200, page.status_code
        return page, login_csrf_from(page.text)

    async def submit_login(self, client: httpx.AsyncClient, username: str, password: str,
                           *, next_value: str | None = None, token: str | None = None):
        if token is None:
            _page, token = await self.login_page(client)
        form = {"username": username, "password": password, "login_csrf": token}
        if next_value is not None:
            form["next"] = next_value
        return await client.post("/login", data=form)

    async def signed_in(self, username: str, password: str, *, peer: str = LOOPBACK):
        """A client with a fresh session for ``username`` and that session's CSRF token."""
        client = await self.client(peer)
        response = await self.submit_login(client, username, password)
        assert response.status_code == 303, (response.status_code, response.text[:200])
        page = await client.get("/pending")
        token = csrf_from(page.text) if page.status_code == 200 else None
        return client, token

    # -- database --------------------------------------------------------------
    def query(self, text: str, params: tuple = ()) -> list[tuple]:
        with self.db.connect("super") as conn:
            return conn.execute(text, params).fetchall()

    def execute(self, text: str, params: tuple = ()) -> None:
        with self.db.connect("super") as conn:
            conn.execute(text, params)

    def password_hash(self, password: str) -> str:
        if password not in self._hashes:
            self._hashes[password] = self.ctx.verifier.hash(password)
        return self._hashes[password]

    def create_user(self, username: str, password: str | None = None, *,
                    operator: bool = True, approver_of: tuple[str, ...] = (),
                    operator_of: tuple[str, ...] | None = None,
                    active: bool = True) -> tuple[str, str]:
        """Insert a user (tenant zero) with roles; return ``(user id, password)``."""
        password = password or new_password()
        user_id = str(self.query(
            "INSERT INTO reflex.users (tenant_id, username, password_hash, active)"
            " VALUES (%s, %s, %s, %s) RETURNING id",
            (TENANT_ZERO_ID, username, self.password_hash(password), active))[0][0])
        tenants = operator_of if operator_of is not None else (
            (TENANT_ZERO_ID,) if operator else ())
        for tenant in tenants:
            self.grant_operator(user_id, tenant)
        for tenant in approver_of:
            self.add_approver(user_id, tenant)
        return user_id, password

    def grant_operator(self, user_id: str, tenant: str = TENANT_ZERO_ID) -> None:
        self.execute("INSERT INTO reflex.user_roles (tenant_id, user_id, role, granted_by)"
                     " VALUES (%s, %s, 'operator', 'test')", (tenant, user_id))
        self.bump_roles(user_id)

    def revoke_operator(self, user_id: str) -> None:
        self.execute("DELETE FROM reflex.user_roles WHERE user_id = %s", (user_id,))
        self.bump_roles(user_id)

    def add_approver(self, user_id: str, tenant: str = TENANT_ZERO_ID) -> None:
        self.execute(
            "INSERT INTO reflex.approvers (tenant_id, user_id, display_name, attest_2sv_at,"
            " attest_2sv_note) VALUES (%s, %s, 'Test approver', now(), 'test fixture')",
            (tenant, user_id))
        self.bump_roles(user_id)

    def deactivate_approver(self, user_id: str) -> None:
        self.execute("UPDATE reflex.approvers SET active = false, deactivated_at = now()"
                     " WHERE user_id = %s AND active", (user_id,))
        self.bump_roles(user_id)

    def bump_roles(self, user_id: str) -> None:
        self.execute("UPDATE reflex.users SET roles_version = roles_version + 1"
                     " WHERE id = %s", (user_id,))

    def other_tenant(self) -> str:
        """A second tenant (``tenant-b``) for cross-tenant cases."""
        self.execute("INSERT INTO reflex.tenants (id, slug, name) VALUES (%s, 'tenant-b',"
                     " 'Tenant B') ON CONFLICT DO NOTHING", (OTHER_TENANT_ID,))
        return OTHER_TENANT_ID

    def set_setting(self, key: str, value: Any) -> None:
        self.execute(
            "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
            " VALUES (NULL, %s, %s::jsonb, 'test') ON CONFLICT (tenant_id, key)"
            " DO UPDATE SET value = EXCLUDED.value, updated_by = 'test'",
            (key, json.dumps(value)))

    def setting(self, key: str) -> Any:
        rows = self.query("SELECT value FROM reflex.settings WHERE tenant_id IS NULL"
                          " AND key = %s", (key,))
        return rows[0][0] if rows else None

    # -- incidents, runs and ledger rows ----------------------------------------
    def insert_proposal(self, *, tenant: str = TENANT_ZERO_ID, srcip: str = "198.18.0.10",
                        agent_name: str = "reflex-test-01", rule_description: str = "Self-test",
                        raw: dict | None = None, state: str = "proposed",
                        approval: str | None = "pending", affected_agents=(),
                        alerts: int = 1, enrichment: dict | None = None) -> dict[str, str]:
        """An incident with ``alerts`` alerts, a run and (optionally) its approval.

        Returns the row IDs. Written as the superuser, independent of the
        later proposal service (WP-12).
        """
        raw_value = raw if raw is not None else {"rule": {"description": rule_description},
                                                 "agent": {"name": agent_name}}
        action = {"srcip": srcip, "agent_id": "013", "agent_name": agent_name,
                  "block_duration_s": 3600}
        digest = hashlib.sha256(json.dumps(action, sort_keys=True).encode()).digest()
        with self.db.connect("super") as conn:
            pv_id = conn.execute(
                "SELECT pv.id FROM reflex.playbook_versions pv JOIN reflex.playbooks p"
                " ON p.id = pv.playbook_id WHERE p.key = 'P1' AND pv.version = 1").fetchone()[0]
            incident_id = conn.execute(
                "INSERT INTO reflex.incidents (tenant_id, group_key_type, srcip, first_seen,"
                " last_seen, alert_count, max_level, rule_ids, agent_ids) VALUES (%s, 'srcip',"
                " %s, now(), now(), %s, 12, '{101470}', '{013}') RETURNING id",
                (tenant, srcip, alerts)).fetchone()[0]
            alert_ids = []
            for _ in range(alerts):
                body = json.dumps(raw_value)
                alert_ids.append(conn.execute(
                    "INSERT INTO reflex.alerts (tenant_id, incident_id, manager_name,"
                    " wazuh_alert_id, wazuh_timestamp, rule_id, rule_level, rule_description,"
                    " agent_id, agent_name, srcip, raw, raw_sha256) VALUES (%s, %s,"
                    " 'wazuh.manager', %s, now(), '101470', 12, %s, '013', %s, %s, %s::jsonb, %s)"
                    " RETURNING id",
                    (tenant, incident_id, secrets.token_hex(8), rule_description, agent_name,
                     srcip, body, hashlib.sha256(body.encode()).digest())).fetchone()[0])
            run_id = conn.execute(
                "INSERT INTO reflex.runs (tenant_id, incident_id, playbook_version_id,"
                " trigger_alert_id, state, srcip, srcip_key, agent_id, action, action_digest,"
                " rollback_key_id, block_expires_at, rollback_next_attempt_at, affected_agents,"
                " dispatched_at, enrichment) VALUES (%s, %s, %s, %s, %s, %s, %s, '013', %s::jsonb,"
                " %s, 'k1', %s, %s, %s, %s, %s::jsonb) RETURNING id",
                (tenant, incident_id, pv_id, alert_ids[0], state, srcip, srcip,
                 json.dumps(action), digest,
                 None if state == "proposed" else "2099-01-01T00:00:00Z",
                 "2099-01-01T00:00:00Z" if state == "rollback_pending" else None,
                 list(affected_agents),
                 None if state in ("proposed", "denied", "expired") else "2026-01-01T00:00:00Z",
                 None if enrichment is None else json.dumps(enrichment))).fetchone()[0]
            approval_id = None
            if approval is not None:
                decided = approval != "pending"
                approval_id = conn.execute(
                    "INSERT INTO reflex.approvals (tenant_id, run_id, status, created_at,"
                    " deadline, decided_at, decided_channel) VALUES (%s, %s, %s, now(),"
                    " now() + interval '15 minutes', %s, %s) RETURNING id",
                    (tenant, run_id, approval, "2026-01-01T00:00:00Z" if decided else None,
                     "telegram" if decided else None)).fetchone()[0]
        return {"incident_id": str(incident_id), "run_id": str(run_id),
                "approval_id": None if approval_id is None else str(approval_id),
                "alert_id": str(alert_ids[0]), "digest": digest.hex()}

    def append_config_changed(self, note: str = "test entry",
                              tenant: str = TENANT_ZERO_ID) -> None:
        """One ``config_changed`` ledger entry through the real append path."""
        from reflex.ledger.append import append_events
        from reflex.ledger.events import Event

        with self.db.connect("app") as conn, conn.transaction():
            append_events(conn, Event(event_type="config_changed", tenant_id=tenant,
                                      actor_type="cli", actor_id="cli:test",
                                      payload={"setting": "test", "old": "\"a\"",
                                               "new": "\"b\"", "note": note}))

    def sessions(self, user_id: str) -> list[tuple]:
        return self.query("SELECT id, session_hash, csrf_hash, revoked_at FROM reflex.sessions"
                          " WHERE user_id = %s ORDER BY created_at", (user_id,))


async def make_operator_client(db, *, pool_size: int = 4, env: dict | None = None,
                               monotonic: Callable[[], float] | None = None,
                               clock: Callable[[], float] | None = None,
                               configure=None) -> OperatorClient:
    """Build an operator app (test mode on) over ``db`` with a fresh session secret."""
    from psycopg_pool import AsyncConnectionPool

    from reflex.config import load_settings
    from reflex.logs import AuthFailureSampler
    from reflex.web import auth
    from reflex.web.operator_app import OperatorContext, create_app

    stack = contextlib.AsyncExitStack()
    environ = db.cluster.environ(db.name)
    environ["REFLEX_TEST_MODE"] = "1"
    environ.update(env or {})
    settings = load_settings(environ)
    pool = AsyncConnectionPool(db.conninfo("app"), min_size=pool_size, max_size=pool_size,
                               open=False, name=f"op-{db.name}", configure=configure)
    await pool.open(wait=True, timeout=30)
    stack.push_async_callback(pool.close)
    throttle = auth.SourceThrottle(settings.operator_forward_gateway,
                                   **({"clock": monotonic} if monotonic else {}))
    ctx = OperatorContext(settings=settings,
                          session_secret=secrets.token_urlsafe(32).encode("ascii"),
                          db_password=db.cluster.app_password, verifier=auth.Verifier(),
                          throttle=throttle, sampler=AuthFailureSampler())
    if clock is not None:
        ctx.clock = clock
    app = create_app(ctx, pool=pool)
    return OperatorClient(app=app, ctx=ctx, db=db, pool=pool, stack=stack)
