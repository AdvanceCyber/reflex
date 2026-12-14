"""Shared pytest fixtures (spec 13.1).

``pg`` starts one PostgreSQL 16 container per test session from the same
digest production uses (``deploy/reflex-host/image-lock.json``, spec 2.4). Later work
packages build on it (migrated template database, app clients, frozen database
time). The superuser password is generated per session and never written out.
"""

from __future__ import annotations

import json
import secrets
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
IMAGE_LOCK = ROOT / "deploy" / "reflex-host" / "image-lock.json"


def postgres_image() -> str:
    """Return ``postgres@sha256:…`` from the image lock (the production digest)."""
    lock = json.loads(IMAGE_LOCK.read_text(encoding="utf-8"))
    digest = lock["digests"]["postgres"]["digest"]
    if not digest.startswith("sha256:") or len(digest) != 71:
        raise RuntimeError("deploy/reflex-host/image-lock.json: malformed postgres digest")
    return f"postgres@{digest}"


# Site settings every Reflex process requires (no built-in defaults: they describe one
# installation). The protected IDs are the production agents the tests guard against.
TEST_PROTECTED_AGENT_IDS = ("000", "005", "008", "010", "011", "012")
REQUIRED_SITE_ENV = {
    "REFLEX_PROTECTED_AGENT_IDS": ",".join(TEST_PROTECTED_AGENT_IDS),
    "REFLEX_ENGINE_BASE_URL": "http://100.64.0.20:8471",
    "REFLEX_TELEGRAM_BOT_ID": "1000000001",
    "REFLEX_TELEGRAM_APPROVAL_CHAT_ID": "1000000002",
}


@dataclass(frozen=True)
class PgServer:
    """Connection facts of the session PostgreSQL container."""

    host: str
    port: int
    user: str
    dbname: str
    password: str = field(repr=False)

    def conninfo(
        self,
        dbname: str | None = None,
        user: str | None = None,
        password: str | None = None,
    ) -> str:
        """Return a libpq conninfo string; defaults to the superuser on ``dbname``."""
        from psycopg.conninfo import make_conninfo

        return make_conninfo(
            host=self.host,
            port=self.port,
            dbname=dbname or self.dbname,
            user=user or self.user,
            password=self.password if password is None else password,
        )


@pytest.fixture(scope="session")
def pg() -> Iterator[PgServer]:
    """A PostgreSQL 16 server (testcontainers, production digest) for the session."""
    from testcontainers.community.postgres import PostgresContainer

    password = secrets.token_urlsafe(24)
    container = PostgresContainer(
        image=postgres_image(),
        username="postgres",
        password=password,
        dbname="reflex",
        driver=None,
    )
    with container as running:
        yield PgServer(
            host=running.get_container_host_ip(),
            port=int(running.get_exposed_port(5432)),
            user="postgres",
            dbname="reflex",
            password=password,
        )


# --------------------------------------------------------------------------
# Migrated databases (spec 13.1, WP-04)
# --------------------------------------------------------------------------
TEMPLATE_DB = "reflex_template"
TEST_AGENT_NAME = "reflex-test-01"


@dataclass(frozen=True)
class MigratedCluster:
    """The session cluster after ``reflex-migrate`` built the template database."""

    server: PgServer
    owner_password: str = field(repr=False)
    app_password: str = field(repr=False)
    app_verifier: str = field(repr=False)
    secrets_dir: Path

    def environ(self, dbname: str) -> dict[str, str]:
        """The ``REFLEX_*`` environment of a ``migrate`` run against ``dbname``."""
        return {
            "REFLEX_DB_HOST": self.server.host,
            "REFLEX_DB_PORT": str(self.server.port),
            "REFLEX_DB_NAME": dbname,
            "REFLEX_SECRETS_DIR": str(self.secrets_dir),
            "REFLEX_TEST_AGENT_NAME": TEST_AGENT_NAME,
            **REQUIRED_SITE_ENV,
        }

    def settings(self, dbname: str):
        from reflex.config import load_settings

        return load_settings(self.environ(dbname))


@dataclass(frozen=True)
class Db:
    """One fresh database cloned from the migrated template."""

    name: str
    cluster: MigratedCluster

    def conninfo(self, role: str) -> str:
        """``role`` is ``app``, ``migrate``, ``owner`` (migrate login) or ``super``."""
        server = self.cluster.server
        if role == "app":
            return server.conninfo(self.name, "reflex_app", self.cluster.app_password)
        if role in ("migrate", "owner"):
            return server.conninfo(self.name, "reflex_migrate", self.cluster.owner_password)
        if role == "super":
            return server.conninfo(self.name)
        raise ValueError(role)

    def connect(self, role: str, *, autocommit: bool = True):
        """A psycopg connection as ``role``; ``owner`` has run ``SET ROLE reflex_owner``."""
        import psycopg

        conn = psycopg.connect(self.conninfo(role), autocommit=autocommit)
        if role == "owner":
            conn.execute("SET ROLE reflex_owner")
            if not autocommit:
                conn.commit()
        return conn

    def settings(self):
        return self.cluster.settings(self.name)


def _write_secret(directory: Path, name: str, value: str) -> None:
    path = directory / name
    path.write_text(value + "\n", encoding="utf-8")
    path.chmod(0o600)


def create_database(server: PgServer, name: str, template: str | None = None) -> None:
    """``CREATE DATABASE name [TEMPLATE template]`` as the superuser."""
    import psycopg
    from psycopg import sql

    query = sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name))
    if template is not None:
        query = sql.SQL("{} TEMPLATE {}").format(query, sql.Identifier(template))
    with psycopg.connect(server.conninfo(), autocommit=True) as conn:
        conn.execute(query)


@pytest.fixture(scope="session")
def migrated(pg: PgServer, tmp_path_factory: pytest.TempPathFactory) -> MigratedCluster:
    """Run ``reflex-migrate`` once against an empty template database (spec 13.1)."""
    from reflex.config import load_migrate_secrets
    from reflex.crypto import scram
    from reflex.migrate.main import migrate, resolve_paths

    secrets_dir = tmp_path_factory.mktemp("migrate-secrets")
    owner_password = secrets.token_urlsafe(32)
    app_password = secrets.token_urlsafe(32)
    app_verifier = scram.verifier(app_password)
    _write_secret(secrets_dir, "db_superuser_password", pg.password)
    _write_secret(secrets_dir, "db_owner_password", owner_password)
    _write_secret(secrets_dir, "db_app_scram_verifier", app_verifier)
    cluster = MigratedCluster(pg, owner_password, app_password, app_verifier, secrets_dir)

    create_database(pg, TEMPLATE_DB)
    settings = cluster.settings(TEMPLATE_DB)
    migrate(settings, load_migrate_secrets(settings), resolve_paths({}))
    return cluster


@pytest.fixture
def db(migrated: MigratedCluster) -> Db:
    """A fresh database cloned from the migrated template, bootstrap ACLs applied.

    Clones are not removed one by one: the whole session container is removed
    when the session ends.
    """
    import psycopg

    from reflex.migrate.main import resolve_paths, run_bootstrap

    name = f"t_{secrets.token_hex(6)}"
    create_database(migrated.server, name, TEMPLATE_DB)
    # Database-level ACLs are not copied from a template: re-run the bootstrap.
    with psycopg.connect(migrated.server.conninfo(name), autocommit=True) as conn:
        run_bootstrap(conn, resolve_paths({}).bootstrap_sql)
    return Db(name, migrated)


# --------------------------------------------------------------------------
# Row builders for database tests (independent of the later service code)
# --------------------------------------------------------------------------
P1_VERSION_SQL = (
    "SELECT pv.id FROM reflex.playbook_versions pv JOIN reflex.playbooks p"
    " ON p.id = pv.playbook_id WHERE p.key = 'P1' AND pv.version = 1"
)


def insert_run(conn, state: str, *, srcip: str, affected_agents=("013",), **overrides) -> str:
    """Insert an incident, an alert and a run in ``state`` for tenant zero; return the run ID.

    The run carries ``block_expires_at``, ``rollback_key_id`` and
    ``rollback_next_attempt_at`` so every state's CHECKs hold. Works for any
    role with INSERT on incidents, alerts and runs (``reflex_app`` included).
    """
    import hashlib
    import json

    from psycopg import sql

    from reflex.constants import TENANT_ZERO_ID

    pv_id = conn.execute(P1_VERSION_SQL).fetchone()[0]
    incident_id = conn.execute(
        "INSERT INTO reflex.incidents (tenant_id, group_key_type, srcip, first_seen, last_seen,"
        " alert_count, max_level, rule_ids, agent_ids)"
        " VALUES (%s, 'srcip', %s, now(), now(), 1, 12, '{101470}', '{013}') RETURNING id",
        (TENANT_ZERO_ID, srcip),
    ).fetchone()[0]
    alert_id = conn.execute(
        "INSERT INTO reflex.alerts (tenant_id, incident_id, manager_name, wazuh_alert_id,"
        " wazuh_timestamp, rule_id, rule_level, rule_description, agent_id, agent_name, srcip,"
        " raw, raw_sha256) VALUES (%s, %s, 'wazuh-manager', %s, now(), '101470', 12,"
        " 'Reflex self-test', '013', 'reflex-test-01', %s, '{}'::jsonb, %s) RETURNING id",
        (TENANT_ZERO_ID, incident_id, secrets.token_hex(8), srcip,
         hashlib.sha256(b"{}").digest()),
    ).fetchone()[0]
    action = {"srcip": srcip, "agent_id": "013", "block_duration_s": 3600}
    values = {
        "tenant_id": TENANT_ZERO_ID,
        "incident_id": incident_id,
        "playbook_version_id": pv_id,
        "trigger_alert_id": alert_id,
        "state": state,
        "srcip": srcip,
        "srcip_key": srcip,
        "agent_id": "013",
        "action": json.dumps(action),
        "action_digest": hashlib.sha256(json.dumps(action).encode()).digest(),
        "rollback_key_id": "k1",
        "block_expires_at": "2099-01-01T00:00:00Z",
        "rollback_next_attempt_at": "2099-01-01T00:00:00Z",
        "affected_agents": list(affected_agents),
    }
    values.update(overrides)
    columns = list(values)
    query = sql.SQL("INSERT INTO reflex.runs ({}) VALUES ({}) RETURNING id").format(
        sql.SQL(", ").join(sql.Identifier(c) for c in columns),
        sql.SQL(", ").join(sql.Placeholder() for _ in columns),
    )
    return str(conn.execute(query, [values[c] for c in columns]).fetchone()[0])


@dataclass(frozen=True)
class LedgerRow:
    """One ledger row built the spec 3.7 way (test-side, independent of WP-05)."""

    seq: int
    occurred_at: str
    tenant_id: str
    event_type: str
    actor_type: str
    actor_id: str
    subject: dict
    payload: dict
    canonical: str
    prev_hash: bytes
    hash: bytes

    def params(self) -> tuple:
        import json

        return (self.seq, self.occurred_at, self.tenant_id, self.event_type, self.actor_type,
                self.actor_id, json.dumps(self.subject), json.dumps(self.payload),
                self.canonical, self.prev_hash, self.hash)


LEDGER_INSERT_SQL = (
    "INSERT INTO reflex.ledger (seq, occurred_at, tenant_id, event_type, actor_type, actor_id,"
    " subject, payload, canonical, prev_hash, hash)"
    " VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s)"
)
GENESIS_HASH = bytes(32)


def build_ledger_row(seq: int, prev_hash: bytes, *, occurred_at: str | None = None) -> LedgerRow:
    """A valid ``config_changed`` entry at ``seq`` chained to ``prev_hash``."""
    import datetime as dt
    import hashlib

    import rfc8785

    from reflex.constants import TENANT_ZERO_ID

    if occurred_at is None:
        occurred_at = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    payload = {"setting": "test", "old": "0", "new": f"{seq}", "note": "wp04 test"}
    obj = {
        "actor": {"id": "cli:test", "type": "cli"},
        "event_type": "config_changed",
        "occurred_at": occurred_at,
        "payload": payload,
        "prev_hash": prev_hash.hex(),
        "seq": seq,
        "subject": {},
        "tenant_id": TENANT_ZERO_ID,
    }
    canonical = rfc8785.dumps(obj).decode("utf-8")
    digest = hashlib.sha256(prev_hash + canonical.encode("utf-8")).digest()
    return LedgerRow(seq, occurred_at, TENANT_ZERO_ID, "config_changed", "cli", "cli:test", {},
                     payload, canonical, prev_hash, digest)


# --------------------------------------------------------------------------
# Machine app clients, keyrings and frozen database time (spec 13.1, WP-06)
# --------------------------------------------------------------------------
ALERTS_DIR = ROOT / "tests" / "fixtures" / "alerts"
MAC_VECTOR = ROOT / "tests" / "fixtures" / "intake_mac_vector.json"
MANAGER_NAME = "wazuh.manager"  # manager.name of the Wazuh manager, check P-02.2


def load_alert(name: str) -> dict:
    """A Wazuh alert fixture from ``tests/fixtures/alerts`` as a dict."""
    return json.loads((ALERTS_DIR / name).read_text(encoding="utf-8"))


def alert_body(alert: dict) -> bytes:
    """Compact JSON bytes, the form ``custom-reflex`` sends (spec 9.2)."""
    return json.dumps(alert, separators=(",", ":")).encode("utf-8")


def new_key() -> str:
    """A fresh 43-character ring key generated at test time (spec 5.3.1)."""
    return secrets.token_urlsafe(32)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@dataclass
class MachineClient:
    """An httpx client on the machine app, backed by a fresh migrated database."""

    client: object
    app: object
    ctx: object
    db: Db
    pool: object
    keys: dict = field(repr=False)
    kid: str = "k1"
    engine_keys: dict = field(default_factory=dict, repr=False)  # engine ring entries

    def headers(self, body: bytes, *, kid: str | None = None, key: str | None = None,
                timestamp: str | None = None) -> dict[str, str]:
        """The three ``X-Reflex-*`` headers for ``body``, signed with the ring entry."""
        import time

        from reflex.crypto import intake_mac

        kid = kid or self.kid
        key = key if key is not None else self.keys[kid]
        ts = timestamp if timestamp is not None else str(int(time.time()))
        return {
            "X-Reflex-Key-Id": kid,
            "X-Reflex-Timestamp": ts,
            "X-Reflex-Signature": intake_mac.sign(key.encode("ascii"), kid, ts, body),
            "Content-Type": "application/json",
        }

    async def post(self, body: bytes | dict, headers: dict[str, str] | None = None,
                   path: str = "/api/v1/intake/wazuh", **sign):
        """POST ``body`` (a dict is compacted) with signed headers unless given."""
        raw = alert_body(body) if isinstance(body, dict) else body
        hdrs = self.headers(raw, **sign) if headers is None else headers
        return await self.client.post(path, content=raw, headers=hdrs)

    async def freeze(self, when) -> None:
        """Pin database time on every pooled connection (``reflex.test_now``, 13.1)."""
        value = when.isoformat() if hasattr(when, "isoformat") else str(when)
        held = []
        try:
            for _ in range(self.pool.max_size):
                conn = await self.pool.getconn()
                held.append(conn)
                await conn.execute("SELECT set_config('reflex.test_now', %s, false)", (value,))
                await conn.commit()
        finally:
            for conn in held:
                await self.pool.putconn(conn)

    def counts(self) -> dict[str, int]:
        """Row counts of the tables intake may write, read as the superuser."""
        from psycopg import sql

        tables = ("alerts", "incidents", "ledger", "runs", "approvals")
        query = sql.SQL("SELECT count(*) FROM reflex.{}")
        with self.db.connect("super") as conn:
            return {t: conn.execute(query.format(sql.Identifier(t))).fetchone()[0]
                    for t in tables}

    def query(self, text: str, params: tuple = ()) -> list[tuple]:
        """Run one read query as the superuser."""
        with self.db.connect("super") as conn:
            return conn.execute(text, params).fetchall()


@pytest.fixture
async def make_machine(db: Db, anyio_backend):
    """Factory for :class:`MachineClient`; ``pool_size=1`` for frozen-time tests."""
    import contextlib

    import httpx
    from psycopg_pool import AsyncConnectionPool

    from reflex.config import load_settings
    from reflex.crypto import keyring
    from reflex.logs import AuthFailureSampler
    from reflex.services import intake
    from reflex.web.machine_app import MachineContext, create_app

    stack = contextlib.AsyncExitStack()

    async def make(*, pool_size: int = 4, test_mode: bool = True, ring_kids=("k1",),
                   bindings: dict | None = None, clock=None, env: dict | None = None,
                   engine_ring_text: str | None = None, rollback_ring_text: str | None = None):
        """``engine_ring_text`` / ``rollback_ring_text``: ring values (fresh ``k1`` if None)."""
        keys = {kid: new_key() for kid in ring_kids}
        engine_ring_text = engine_ring_text or f"v1;active=k1;k1={new_key()}"
        rollback_ring_text = rollback_ring_text or f"v1;active=k1;k1={new_key()}"
        engine_ring = keyring.parse(engine_ring_text, name="engine_jwt_keyring")
        engine_keys = {kid: engine_ring.get(kid).decode("ascii") for kid in engine_ring.kids}
        ring_text = f"v1;active={ring_kids[0]};" + ";".join(f"{k}={v}" for k, v in keys.items())
        ring = keyring.parse(ring_text, name="intake_hmac_keyring")
        binding_map = bindings or {k: {"tenant": "tenant0", "manager": MANAGER_NAME}
                                   for k in ring_kids}
        environ = db.cluster.environ(db.name)
        environ["REFLEX_INTAKE_KEY_BINDINGS"] = json.dumps(binding_map)
        if test_mode:
            environ["REFLEX_TEST_MODE"] = "1"
        environ.update(env or {})
        settings = load_settings(environ)
        with db.connect("app") as conn:
            resolved = intake.resolve_bindings(settings.intake_key_bindings,
                                               intake.load_tenant_ids(conn))
        pool = AsyncConnectionPool(db.conninfo("app"), min_size=pool_size, max_size=pool_size,
                                   open=False, name=f"test-{db.name}")
        await pool.open(wait=True, timeout=30)
        stack.push_async_callback(pool.close)
        ctx = MachineContext(settings=settings, intake_ring=ring, bindings=resolved,
                             engine_ring=engine_ring,
                             rollback_ring=keyring.parse(rollback_ring_text,
                                                         name="rollback_token_keyring"),
                             db_password=db.cluster.app_password, sampler=AuthFailureSampler())
        if clock is not None:
            ctx.clock = clock
        app = create_app(ctx, pool=pool)
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                   base_url="http://127.0.0.1:8470", follow_redirects=False)
        await stack.enter_async_context(client)
        return MachineClient(client=client, app=app, ctx=ctx, db=db, pool=pool, keys=keys,
                             kid=ring_kids[0], engine_keys=engine_keys)

    try:
        yield make
    finally:
        await stack.aclose()


@pytest.fixture
async def machine(make_machine) -> MachineClient:
    """A machine client with a 4-connection pool, ring ``k1`` bound to tenant0."""
    return await make_machine()


# --------------------------------------------------------------------------
# Admin CLI runner (spec 12.8, WP-08)
# --------------------------------------------------------------------------
TEST_AGENT_ID = "013"


@dataclass
class CliResult:
    """Exit code and output of one in-process ``reflex`` invocation."""

    code: int
    out: str
    err: str

    def json(self):
        return json.loads(self.out)

    def lines(self) -> list:
        return [json.loads(line) for line in self.out.splitlines() if line.strip()]

    def error(self) -> dict:
        return json.loads(self.err.strip().splitlines()[-1])


@dataclass
class CliRunner:
    """Runs ``reflex.cli.main.run`` against a fresh migrated database as ``reflex_app``."""

    db: Db
    environ: dict = field(repr=False)

    def __call__(self, *argv: str, stdin: str = "", passwords=(), extra: dict | None = None,
                 tty: bool = False, stdout_tty: bool = False) -> CliResult:
        import io

        from reflex.cli.main import run

        class _Stdin(io.StringIO):
            def isatty(self) -> bool:  # a terminal stand-in
                return tty

        class _Stdout(io.StringIO):
            def isatty(self) -> bool:  # a terminal stand-in for stdout
                return stdout_tty

        answers = list(passwords)

        def prompt(_text: str) -> str:
            if not answers:
                raise AssertionError("unexpected password prompt")
            return answers.pop(0)

        out, err = _Stdout(), io.StringIO()
        variables = dict(self.environ)
        variables.update(extra or {})
        code = run(list(argv), env=variables, stdin=_Stdin(stdin), stdout=out, stderr=err,
                   prompt=prompt)
        return CliResult(code, out.getvalue(), err.getvalue())

    def query(self, text: str, params: tuple = ()) -> list[tuple]:
        """One query as the superuser."""
        with self.db.connect("super") as conn:
            return conn.execute(text, params).fetchall()

    def execute(self, text: str, params: tuple = ()) -> None:
        with self.db.connect("super") as conn:
            conn.execute(text, params)

    def config_changes(self) -> list[tuple]:
        """``(seq, actor_id, payload)`` of every ``config_changed`` entry, in order."""
        return self.query(
            "SELECT seq, actor_id, payload FROM reflex.ledger"
            " WHERE event_type = 'config_changed' ORDER BY seq"
        )

    def ledger_count(self) -> int:
        return self.query("SELECT count(*) FROM reflex.ledger")[0][0]

    def setting(self, key: str):
        rows = self.query(
            "SELECT value FROM reflex.settings WHERE tenant_id IS NULL AND key = %s", (key,))
        return rows[0][0] if rows else None

    def set_setting(self, key: str, value) -> None:
        self.execute(
            "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
            " VALUES (NULL, %s, %s::jsonb, 'test') ON CONFLICT (tenant_id, key)"
            " DO UPDATE SET value = EXCLUDED.value, updated_by = 'test'",
            (key, json.dumps(value)),
        )


@pytest.fixture
def cli(db: Db, tmp_path: Path) -> CliRunner:
    """A CLI runner: test mode on, test agent ``013``/``reflex-test-01`` pinned."""
    secrets_dir = tmp_path / "cli-secrets"
    secrets_dir.mkdir()
    _write_secret(secrets_dir, "db_app_password", db.cluster.app_password)
    variables = db.cluster.environ(db.name)
    variables.update({"REFLEX_SECRETS_DIR": str(secrets_dir), "REFLEX_TEST_MODE": "1",
                      "REFLEX_TEST_AGENT_ID": TEST_AGENT_ID})
    return CliRunner(db=db, environ=variables)


# --------------------------------------------------------------------------
# Operator app clients (spec 13.1, WP-09); helpers in tests/operator_support.py
# --------------------------------------------------------------------------
@pytest.fixture
async def make_operator(db: Db, anyio_backend):
    """Factory for :class:`operator_support.OperatorClient` over a fresh database."""
    from operator_support import make_operator_client

    built = []

    async def make(**options):
        client = await make_operator_client(db, **options)
        built.append(client)
        return client

    try:
        yield make
    finally:
        for client in reversed(built):
            await client.stack.aclose()


@pytest.fixture
async def operator(make_operator):
    """An operator app with a 4-connection pool, test mode on."""
    return await make_operator()


# --------------------------------------------------------------------------
# Worker harness (spec 4.5, 13.1, WP-10)
# --------------------------------------------------------------------------
class FakeMono:
    """An injectable monotonic clock (spec 10.5 tests): call it, or set ``now``."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


@dataclass
class WorkerHarness:
    """A :class:`reflex.worker.scheduler.WorkerContext` on a fresh database, test mode on."""

    db: Db
    ctx: object
    pool: object
    mono: FakeMono
    paths: object
    environ: dict = field(repr=False)

    async def freeze(self, when) -> None:
        """Pin database time (``reflex.test_now``) on every pooled connection."""
        value = when.isoformat() if hasattr(when, "isoformat") else str(when)
        held = []
        try:
            for _ in range(self.pool.max_size):
                conn = await self.pool.getconn()
                held.append(conn)
                await conn.execute("SELECT set_config('reflex.test_now', %s, false)", (value,))
                await conn.commit()
        finally:
            for conn in held:
                await self.pool.putconn(conn)

    def query(self, text: str, params: tuple = ()) -> list[tuple]:
        with self.db.connect("super") as conn:
            return conn.execute(text, params).fetchall()

    def execute(self, text: str, params: tuple = ()) -> None:
        with self.db.connect("super") as conn:
            conn.execute(text, params)

    def setting(self, key: str):
        rows = self.query(
            "SELECT value FROM reflex.settings WHERE tenant_id IS NULL AND key = %s", (key,))
        return rows[0][0] if rows else None

    def set_setting(self, key: str, value) -> None:
        self.execute(
            "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
            " VALUES (NULL, %s, %s::jsonb, 'test') ON CONFLICT (tenant_id, key)"
            " DO UPDATE SET value = EXCLUDED.value, updated_by = 'test'",
            (key, json.dumps(value)))

    def events(self, event_type: str | None = None) -> list[tuple]:
        """``(seq, event_type, actor_type, actor_id, subject, payload)`` in seq order."""
        rows = self.query("SELECT seq, event_type, actor_type, actor_id, subject, payload"
                          " FROM reflex.ledger ORDER BY seq")
        return [r for r in rows if event_type is None or r[1] == event_type]

    def notices(self) -> list[str]:
        return [r[0] for r in self.query(
            "SELECT desired_text FROM reflex.telegram_messages WHERE kind = 'notice'"
            " ORDER BY created_at, id")]

    def db_now(self):
        return self.query("SELECT now()")[0][0]


def worker_environ(db: Db, tmp: Path) -> dict[str, str]:
    """``REFLEX_*`` of a worker on ``db``: test mode, test agent 013, paths under ``tmp``."""
    environ = db.cluster.environ(db.name)
    environ.update({
        "REFLEX_TEST_MODE": "1",
        "REFLEX_TEST_AGENT_ID": TEST_AGENT_ID,
        "REFLEX_HEARTBEAT_FILE": str(tmp / "heartbeat"),
        "REFLEX_ANCHOR_LOG": str(tmp / "anchor.log"),
        "REFLEX_WORKER_BACKUP_STATUS_FILE": str(tmp / "status" / "backup-status.json"),
        "REFLEX_BACKUP_STATUS_DIR": str(tmp / "status"),
        "REFLEX_BACKUP_DIR": str(tmp / "backups"),
        "REFLEX_BACKUP_RECIPIENT_FILE": str(tmp / "recipient.txt"),
    })
    (tmp / "status").mkdir(exist_ok=True)
    (tmp / "backups").mkdir(exist_ok=True)
    return environ


@pytest.fixture
async def make_worker(db: Db, tmp_path: Path, anyio_backend):
    """Factory for :class:`WorkerHarness`; every harness shares the test's database."""
    import contextlib

    from psycopg_pool import AsyncConnectionPool

    from reflex.config import load_runtime_paths, load_settings
    from reflex.worker.scheduler import WorkerContext

    stack = contextlib.AsyncExitStack()
    environ = worker_environ(db, tmp_path)

    async def make(*, pool_size: int = 2, env: dict | None = None) -> WorkerHarness:
        variables = dict(environ)
        variables.update(env or {})
        settings = load_settings(variables)
        paths = load_runtime_paths(variables)
        pool = AsyncConnectionPool(db.conninfo("app"), min_size=pool_size, max_size=pool_size,
                                   open=False, name=f"worker-{db.name}")
        await pool.open(wait=True, timeout=30)
        stack.push_async_callback(pool.close)
        mono = FakeMono()
        ctx = WorkerContext(settings=settings, pool=pool, paths=paths, mono=mono)
        return WorkerHarness(db=db, ctx=ctx, pool=pool, mono=mono, paths=paths,
                             environ=variables)

    try:
        yield make
    finally:
        await stack.aclose()


@pytest.fixture
async def worker(make_worker) -> WorkerHarness:
    return await make_worker()


def insert_proposal(conn, *, srcip: str, created_at, deadline, card_text: str | None = None
                    ) -> tuple[str, str]:
    """A ``proposed`` run with its pending approval (and card row); returns (run, approval)."""
    from reflex.constants import TENANT_ZERO_ID

    run_id = insert_run(conn, "proposed", srcip=srcip)
    approval_id = str(conn.execute(
        "INSERT INTO reflex.approvals (tenant_id, run_id, created_at, deadline)"
        " VALUES (%s, %s, %s, %s) RETURNING id",
        (TENANT_ZERO_ID, run_id, created_at, deadline)).fetchone()[0])
    if card_text is not None:
        conn.execute(
            "INSERT INTO reflex.telegram_messages (tenant_id, kind, run_id, approval_id,"
            " chat_id, desired_text, desired_buttons, priority, sent_version)"
            " VALUES (%s, 'card', %s, %s, 1000000002, %s, %s::jsonb, 1, 1)",
            (TENANT_ZERO_ID, run_id, approval_id, card_text,
             json.dumps([{"label": "Approve", "action": "a", "ref": "x"},
                         {"label": "Deny", "action": "d", "ref": "x"}])))
    return run_id, approval_id
