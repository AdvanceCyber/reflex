"""Helpers for the engine endpoint tests (WP-15): claim and callback tokens as n8n signs
them, and dispatched runs made by the real dispatcher on one database.

:class:`EngineEnv` holds a worker harness and a machine app on the same fresh
database, sharing one rollback ring, with P1 enabled for test agent 013 and the
kill switch off. :meth:`EngineEnv.dispatched` approves a run (the rows a T2
commit leaves behind), lets the real dispatcher deliver it to the respx engine
mock and returns the decoded dispatch claims, so every claim and callback in
these tests echoes a real nonce and a real rollback token, exactly as the n8n
workflows do (spec 7.3). Keys are generated at test time.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
import warnings
from dataclasses import dataclass, field
from typing import Any

import jwt

from conftest import TEST_AGENT_ID, new_key
from dispatch_support import FakeTime, Keys, approved_run
from mocks.n8n_engine import EngineMock
from p1_support import MACHINE_ENV, enable_p1
from reflex.services import dispatch
from reflex.worker.dispatcher import Dispatcher

CLAIM_PATH = "/api/engine/claim"
CALLBACK_PATH = "/api/engine/callback"
CLAIM_AUD = "reflex-engine-claim"
CALLBACK_AUD = "reflex-engine-callback"
ISSUER = "n8n-reflex"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def sign(claims: dict, key: str | bytes, *, header: dict | None = None,
         algorithm: str = "HS256") -> str:
    """A compact JWS of ``claims``. With ``header``, the header bytes are exactly that JSON
    and the signature is HMAC-``algorithm`` over the signing input (for hostile headers)."""
    key_bytes = key.encode("ascii") if isinstance(key, str) else key
    if header is None:
        with warnings.catch_warnings():  # HS384/HS512 with a 43-byte key, on purpose
            warnings.simplefilter("ignore", jwt.InsecureKeyLengthWarning)
            return jwt.encode(claims, key_bytes, algorithm=algorithm)
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
              "HS512": hashlib.sha512}.get(algorithm, hashlib.sha256)
    signing_input = (b64url(json.dumps(header, separators=(",", ":")).encode()) + "."
                     + b64url(json.dumps(claims, separators=(",", ":")).encode()))
    signature = hmac.new(key_bytes, signing_input.encode("ascii"), digest).digest()
    return signing_input + "." + b64url(signature)


def times(now: int | None = None, *, lifetime: int = 120) -> dict[str, int]:
    iat = int(time.time()) if now is None else now
    return {"iat": iat, "nbf": iat - 30, "exp": iat + lifetime}


def claim_claims(dispatch_claims: dict, **overrides: Any) -> dict:
    """The claim token n8n's "Sign claim" node builds from a dispatch payload (7.3)."""
    claims = {"iss": ISSUER, "aud": CLAIM_AUD, "jti": "claim:" + dispatch_claims["jti"],
              **times(), "run_id": dispatch_claims["run_id"],
              "purpose": dispatch_claims["purpose"], "dispatch_jti": dispatch_claims["jti"],
              "rollback_token": dispatch_claims["rollback_token"]}
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not DROP}


def callback_claims(dispatch_claims: dict, **overrides: Any) -> dict:
    """The callback token n8n's "Sign callback" node builds (7.3), a success by default."""
    claims = {"iss": ISSUER, "aud": CALLBACK_AUD, "jti": "cb:" + dispatch_claims["jti"],
              **times(), "run_id": dispatch_claims["run_id"],
              "purpose": dispatch_claims["purpose"], "dispatch_jti": dispatch_claims["jti"],
              "status": "succeeded", "wazuh_http_status": 200,
              "affected_agents": [dispatch_claims["agent_id"]], "failed_agents": [],
              "error": "", "rollback_token": dispatch_claims["rollback_token"],
              "completed_at": int(time.time())}
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not DROP}


class _Drop:
    def __repr__(self) -> str:
        return "DROP"


DROP = _Drop()  # an override value that removes the claim


@dataclass
class Dispatched:
    """A run the dispatcher delivered: IDs, the nonce row and the decoded dispatch claims."""

    ids: dict
    nonce_id: str
    claims: dict = field(repr=False)

    @property
    def run_id(self) -> str:
        return self.ids["run_id"]

    @property
    def jti(self) -> str:
        return self.claims["jti"]


@dataclass
class EngineEnv:
    worker: Any
    machine: Any
    keys: Keys
    fake: FakeTime = field(default_factory=FakeTime)

    @property
    def engine_key(self) -> str:
        return self.machine.engine_keys[self.machine.ctx.engine_ring.active]

    # -- database ---------------------------------------------------------------
    def super(self):
        return self.worker.db.connect("super")

    def query(self, text: str, params: tuple = ()) -> list[tuple]:
        return self.worker.query(text, params)

    def execute(self, text: str, params: tuple = ()) -> None:
        self.worker.execute(text, params)

    def run(self, run_id: str) -> dict:
        row = self.query(
            "SELECT state, state_reason, block_started_at, block_expires_at, affected_agents,"
            " failed_agents, wazuh_http_status, dispatched_at, rollback_next_attempt_at"
            " FROM reflex.runs WHERE id = %s", (run_id,))[0]
        keys = ("state", "state_reason", "block_started_at", "block_expires_at",
                "affected_agents", "failed_agents", "wazuh_http_status", "dispatched_at",
                "rollback_next_attempt_at")
        return dict(zip(keys, row, strict=True))

    def events(self, event_type: str | None = None, run_id: str | None = None) -> list[tuple]:
        """``(seq, event_type, actor_type, actor_id, subject, payload)`` in seq order."""
        return [e for e in self.worker.events(event_type)
                if run_id is None or (e[4] or {}).get("run_id") == run_id]

    def payloads(self, event_type: str, run_id: str | None = None) -> list[dict]:
        return [e[5] for e in self.events(event_type, run_id)]

    def claims_rows(self, nonce_id: str) -> list[tuple]:
        return self.query("SELECT outcome, refusal_reason, claimed_at FROM reflex.nonce_claims"
                          " WHERE nonce_id = %s", (nonce_id,))

    def receipts(self, run_id: str) -> list[dict]:
        rows = self.query(
            "SELECT callback_jti, purpose, status, wazuh_http_status, affected_agents,"
            " failed_agents, error, completed_at, late, applied FROM reflex.callback_receipts"
            " WHERE run_id = %s ORDER BY received_at", (run_id,))
        keys = ("callback_jti", "purpose", "status", "wazuh_http_status", "affected_agents",
                "failed_agents", "error", "completed_at", "late", "applied")
        return [dict(zip(keys, r, strict=True)) for r in rows]

    def card(self, run_id: str) -> tuple[str, list, int]:
        return self.query("SELECT desired_text, desired_buttons, priority"
                          " FROM reflex.telegram_messages WHERE run_id = %s AND kind = 'card'",
                          (run_id,))[0]

    def notices(self) -> list[tuple[str, list]]:
        return [(r[0], r[1]) for r in self.query(
            "SELECT desired_text, desired_buttons FROM reflex.telegram_messages"
            " WHERE kind = 'notice' ORDER BY created_at, id")]

    async def freeze(self, when) -> None:
        """Pin database time on the worker's and the machine's pools."""
        await self.worker.freeze(when)
        await self.machine.freeze(when)

    # -- dispatch ---------------------------------------------------------------
    def dispatcher(self) -> Dispatcher:
        return Dispatcher(self.keys.dispatch_key, self.keys.ring,
                          password=self.worker.db.cluster.app_password,
                          sleep=self.fake.sleep, clock=self.fake.clock)

    async def dispatched(self, srcip: str, **approved: Any) -> Dispatched:
        """Approve a run for ``srcip`` and let the real dispatcher deliver it (202)."""
        with self.super() as conn:
            ids = approved_run(conn, srcip, **approved)
        dispatcher = self.dispatcher()
        try:
            with EngineMock(script=(202,)) as engine:
                started = await dispatcher.scan(self.worker.ctx)
                await dispatcher.drain()
        finally:
            await dispatcher.close()
        assert started == [ids["run_id"]], started
        (request,) = engine.requests
        claims = json.loads(b64decode(request.bearer.split(".")[1]))
        (nonce_id,), = self.query("SELECT id::text FROM reflex.nonces WHERE jti = %s",
                                  (claims["jti"],))
        return Dispatched(ids=ids, nonce_id=nonce_id, claims=claims)

    async def prepared(self, srcip: str, **approved: Any) -> Dispatched:
        """T5 committed with no HTTP request (for race tests): the run is ``dispatched``."""
        with self.super() as conn:
            ids = approved_run(conn, srcip, **approved)
        async with self.worker.pool.connection() as conn, conn.transaction():
            prepared = await dispatch.prepare_act(
                conn, ids["run_id"], dispatch_key=self.keys.dispatch_key,
                rollback_ring=self.keys.ring, base_url=self.worker.ctx.settings.engine_base_url,
                chat_id=self.worker.ctx.chat_id, test_mode=True)
        assert isinstance(prepared, dispatch.Prepared), prepared
        claims = json.loads(b64decode(prepared.bearer.split(".")[1]))
        return Dispatched(ids=ids, nonce_id=prepared.nonce_id, claims=claims), prepared

    async def rollback_dispatched(self, d: Dispatched, *, attempt: int = 1,
                                  run_attempts: int | None = None, nonce_cycle: int = 1,
                                  run_cycle: int = 1, claim: bool = False) -> Dispatched:
        """Act-claim and succeed ``d``, then put it in ``rollback_dispatched`` (cycle
        ``run_cycle``, attempt ``run_attempts``) with a rollback nonce for ``nonce_cycle`` /
        ``attempt``, the rows T12 and T14 leave (WP-16 writes them in production). Returns
        the rollback nonce with the dispatch claims n8n would echo; ``claim=True`` claims it."""
        assert (await self.claim(d)).status_code == 200
        assert (await self.callback(d)).status_code == 200
        run_attempts = attempt if run_attempts is None else run_attempts
        self.execute("UPDATE reflex.runs SET state = 'rollback_pending', rollback_attempts = 0,"
                     " rollback_next_attempt_at = now() WHERE id = %s", (d.run_id,))
        if run_cycle > 1:
            for cycle in range(2, run_cycle + 1):
                self.execute("UPDATE reflex.runs SET state = 'rollback_dispatched',"
                             " rollback_attempts = 6 WHERE id = %s", (d.run_id,))
                self.execute("UPDATE reflex.runs SET state = 'rollback_failed' WHERE id = %s",
                             (d.run_id,))
                self.execute("UPDATE reflex.runs SET state = 'rollback_pending',"
                             " rollback_cycle = %s, rollback_attempts = 0,"
                             " rollback_next_attempt_at = now() WHERE id = %s",
                             (cycle, d.run_id))
        self.execute("UPDATE reflex.runs SET state = 'rollback_dispatched', rollback_attempts = %s"
                     " WHERE id = %s", (run_attempts, d.run_id))
        jti = secrets.token_urlsafe(24)
        stored = json.loads(self.query("SELECT claims_json FROM reflex.nonces WHERE id = %s",
                                       (d.nonce_id,))[0][0])
        stored.update(jti=jti, purpose="rollback", aud="reflex-p1-rollback")
        (nonce_id,), = self.query(
            "INSERT INTO reflex.nonces (tenant_id, run_id, purpose, rollback_cycle, attempt,"
            " jti, claims_json, issued_at, expires_at) SELECT tenant_id, id, 'rollback', %s,"
            " %s, %s, %s, now(), now() + interval '120 seconds' FROM reflex.runs WHERE id = %s"
            " RETURNING id::text", (nonce_cycle, attempt, jti, json.dumps(stored), d.run_id))
        rb = Dispatched(ids=d.ids, nonce_id=nonce_id,
                        claims={**d.claims, "jti": jti, "purpose": "rollback"})
        if claim:
            assert (await self.claim(rb)).status_code == 200
        return rb

    # -- requests ---------------------------------------------------------------
    async def post(self, path: str, token: str | None, *, body: bytes = b"{}",
                   authorization: str | None = None):
        headers = {"Content-Type": "application/json"}
        if authorization is not None:
            headers["Authorization"] = authorization
        elif token is not None:
            headers["Authorization"] = "Bearer " + token
        return await self.machine.client.post(path, content=body, headers=headers)

    async def claim(self, d: Dispatched, *, key: str | None = None, **overrides: Any):
        token = sign(claim_claims(d.claims, **overrides), key or self.engine_key)
        return await self.post(CLAIM_PATH, token)

    async def callback(self, d: Dispatched, *, key: str | None = None, **overrides: Any):
        token = sign(callback_claims(d.claims, **overrides), key or self.engine_key)
        return await self.post(CALLBACK_PATH, token)


async def build(make_worker, make_machine, *, engine_ring_text: str | None = None,
                worker_pool: int = 4, machine_pool: int = 4, **p1: Any) -> EngineEnv:
    """A worker and a machine app on one database, one rollback ring, P1 on, switch off."""
    keys = Keys()
    worker = await make_worker(pool_size=worker_pool)
    machine = await make_machine(env=MACHINE_ENV, pool_size=machine_pool,
                                 engine_ring_text=engine_ring_text,
                                 rollback_ring_text=keys.ring_text)
    enable_p1(machine.db, **p1)
    return EngineEnv(worker=worker, machine=machine, keys=keys)


def engine_ring(*kids: str, active: str | None = None) -> tuple[str, dict[str, str]]:
    """A fresh engine ring value and its entries (``k1`` if no kid is given)."""
    kids = kids or ("k1",)
    entries = {kid: new_key() for kid in kids}
    text = f"v1;active={active or kids[0]};" + ";".join(f"{k}={v}" for k, v in entries.items())
    return text, entries


__all__ = ["DROP", "TEST_AGENT_ID", "Dispatched", "EngineEnv", "build", "callback_claims",
           "claim_claims", "engine_ring", "sign", "times"]
