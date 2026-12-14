"""``reflex-migrate``: bootstrap, login verifiers, Alembic upgrade (spec 3.1).

[REQ-DATA-001, REQ-DATA-006]

Runs once per deploy in the one-shot ``migrate`` service (spec 1.3), after
``db`` is healthy and before every other service. In order:

1. Load settings and the three ``migrate`` secrets (``db_superuser_password``,
   ``db_owner_password``, ``db_app_scram_verifier``); any configuration error
   exits 78.
2. As ``postgres``: run ``migrations/bootstrap.sql`` (idempotent), then set
   the two login passwords from SCRAM-SHA-256 verifiers with
   ``ALTER ROLE … PASSWORD <literal>``: ``reflex_migrate`` from a verifier of
   the owner password computed here, ``reflex_app`` from the rendered
   verifier. No plaintext password is ever part of SQL text (A-05).
3. As ``reflex_migrate``: ``SET ROLE reflex_owner``, then ``alembic upgrade
   head`` on that connection, so every object is owned by ``reflex_owner``.

``reflex-migrate --rotate-login`` connects to nothing: it prints the
``ALTER ROLE`` statements (fresh SCRAM verifiers) for the ``postgres`` and
``reflex_migrate`` logins, to be piped into ``psql`` inside ``db`` over peer
authentication when those passwords are rotated (spec 11.5; see
:func:`rotate_login_sql`).

Exit status: 0 on success, 78 on a configuration error, 1 on any database or
migration failure (logged as ``migrate_failed`` with the error class and the
first line of its message, redacted like every line).

Locations: ``REFLEX_MIGRATIONS_DIR`` (directory holding ``alembic.ini``) and
``REFLEX_SEEDS_DIR``. Defaults: the source checkout's ``migrations/`` and
``seeds/`` when present, else ``/app/migrations`` and ``/app/seeds`` (the
image paths; spec 10.2 names ``/app/seeds/critical-infra.json``).
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import psycopg
from psycopg import sql

from reflex import logs
from reflex.config import (
    ConfigError,
    MigrateSecrets,
    Settings,
    config_exit,
    load_migrate_secrets,
    load_or_exit,
    load_settings,
)
from reflex.crypto import scram
from reflex.db.pool import APP_ROLE, MIGRATE_ROLE, SUPERUSER_ROLE, conninfo

log = logging.getLogger("reflex.migrate")

SERVICE: Final = "reflex-migrate"
CONNECT_ATTEMPTS: Final = 30  # one per second: db is healthy before migrate starts (1.3)
_SOURCE_ROOT: Final = Path(__file__).resolve().parents[3]
_IMAGE_ROOT: Final = Path("/app")


@dataclass(frozen=True)
class Paths:
    """Where the Alembic environment and the seed files are."""

    migrations: Path
    seeds: Path

    @property
    def alembic_ini(self) -> Path:
        return self.migrations / "alembic.ini"

    @property
    def bootstrap_sql(self) -> Path:
        return self.migrations / "bootstrap.sql"


def resolve_paths(env: Mapping[str, str] | None = None) -> Paths:
    """Locate ``migrations/`` and ``seeds/`` (environment, source checkout, image)."""
    env = os.environ if env is None else env
    configured = env.get("REFLEX_MIGRATIONS_DIR", "").strip()
    if configured:
        migrations = Path(configured)
    elif (_SOURCE_ROOT / "migrations" / "alembic.ini").is_file():
        migrations = _SOURCE_ROOT / "migrations"
    else:
        migrations = _IMAGE_ROOT / "migrations"
    seeds_cfg = env.get("REFLEX_SEEDS_DIR", "").strip()
    seeds = Path(seeds_cfg) if seeds_cfg else migrations.parent / "seeds"
    paths = Paths(migrations=migrations, seeds=seeds)
    for required in (paths.alembic_ini, paths.bootstrap_sql):
        if not required.is_file():
            raise ConfigError(f"migration file {required} is missing")
    if not paths.seeds.is_dir():
        raise ConfigError(f"seed directory {paths.seeds} is missing")
    return paths


def check_verifier(secrets: MigrateSecrets) -> str:
    """Return the app verifier if it parses as SCRAM-SHA-256, else raise ConfigError."""
    try:
        scram.parse_verifier(secrets.db_app_scram_verifier)
    except scram.ScramError as exc:
        raise ConfigError(f"db_app_scram_verifier: {exc}") from None
    return secrets.db_app_scram_verifier


def _connect(info: str, *, autocommit: bool) -> psycopg.Connection:
    last: Exception | None = None
    for attempt in range(1, CONNECT_ATTEMPTS + 1):
        try:
            return psycopg.connect(info, autocommit=autocommit)
        except psycopg.OperationalError as exc:
            last = exc
            logs.log_event(log, "migrate_db_wait", logging.WARNING, attempt=attempt)
            time.sleep(1)
    assert last is not None
    raise last


def run_bootstrap(conn: psycopg.Connection, bootstrap_sql: Path) -> None:
    """Run ``bootstrap.sql`` as the superuser on ``conn`` (autocommit, idempotent)."""
    conn.execute(bootstrap_sql.read_text(encoding="utf-8"))


def set_login_verifiers(
    conn: psycopg.Connection, *, migrate_verifier: str, app_verifier: str
) -> None:
    """``ALTER ROLE … PASSWORD '<verifier>'`` for the two login roles (spec 3.1)."""
    for role, value in ((MIGRATE_ROLE, migrate_verifier), (APP_ROLE, app_verifier)):
        scram.parse_verifier(value)  # never send anything but a verifier
        conn.execute(
            sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(value))
        )


def alembic_upgrade(settings: Settings, owner_password: str, paths: Paths) -> str:
    """Run ``alembic upgrade head`` as ``reflex_migrate`` under ``SET ROLE reflex_owner``.

    Returns the database revision afterwards.
    """
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine
    from sqlalchemy.pool import NullPool

    info = conninfo(settings, password=owner_password, user=MIGRATE_ROLE,
                    application_name=SERVICE)
    engine = create_engine(
        "postgresql+psycopg://",
        creator=lambda: _connect(info, autocommit=False),
        poolclass=NullPool,
    )
    try:
        with engine.connect() as conn:
            conn.exec_driver_sql("SET ROLE reflex_owner")
            conn.commit()
            cfg = Config(str(paths.alembic_ini))
            cfg.attributes["connection"] = conn
            cfg.attributes["seeds_dir"] = str(paths.seeds)
            cfg.attributes["telegram_bot_id"] = settings.telegram_bot_id
            command.upgrade(cfg, "head")
            conn.commit()
            revision = conn.exec_driver_sql(
                "SELECT version_num FROM reflex.alembic_version"
            ).scalar_one()
            conn.rollback()
            return str(revision)
    finally:
        engine.dispose()


def migrate(settings: Settings, secrets: MigrateSecrets, paths: Paths) -> str:
    """Steps 2 and 3 of the module docstring; returns the final Alembic revision."""
    app_verifier = check_verifier(secrets)
    migrate_verifier = scram.verifier(secrets.db_owner_password)
    super_info = conninfo(settings, password=secrets.db_superuser_password,
                          user=SUPERUSER_ROLE, application_name=SERVICE)
    with _connect(super_info, autocommit=True) as conn:
        run_bootstrap(conn, paths.bootstrap_sql)
        logs.log_event(log, "migrate_bootstrap_done")
        set_login_verifiers(conn, migrate_verifier=migrate_verifier, app_verifier=app_verifier)
        logs.log_event(log, "migrate_logins_set")
    revision = alembic_upgrade(settings, secrets.db_owner_password, paths)
    logs.log_event(log, "migrate_done", revision=revision)
    return revision


def _sql_verifier_literal(value: str) -> str:
    """Quote a SCRAM verifier as an SQL string literal (its alphabet has no quote or backslash)."""
    scram.parse_verifier(value)  # base64, digits, '$', ':' and the fixed prefix only
    if "'" in value or "\\" in value:  # unreachable after parse_verifier; kept as a hard guard
        raise scram.ScramError("verifier holds a quote character")
    return f"'{value}'"


def rotate_login_sql(secrets: MigrateSecrets) -> str:
    """SQL that sets the superuser and ``reflex_migrate`` passwords from fresh verifiers.

    Spec 11.5, "DB owner and superuser passwords": after ``render-secrets.sh
    deploy`` has rendered the rotated values, the superuser password in the
    files no longer matches the database, so ``migrate`` cannot log in as
    ``postgres``. The path that needs no old password is the image's local
    peer authentication (``POSTGRES_INITDB_ARGS --auth-local=peer``, spec 1.3):
    the statements printed here are piped into ``psql`` running inside ``db``
    as its own ``postgres`` OS user::

        docker compose -p reflex run --rm --no-deps -T migrate reflex-migrate --rotate-login \\
          | docker compose -p reflex exec -T db \\
              psql -X -q -v ON_ERROR_STOP=1 -h /var/run/postgresql -U postgres -d reflex

    The values travel only through that pipe as verifiers, never as
    plaintext, argv or a file. A normal ``migrate`` run afterwards
    (``docker compose -p reflex up -d``) logs in with the new superuser
    password and re-sets ``reflex_app`` from its rendered verifier.
    """
    lines = [
        f"ALTER ROLE {role} PASSWORD {_sql_verifier_literal(scram.verifier(password))};"
        for role, password in (
            (SUPERUSER_ROLE, secrets.db_superuser_password),
            (MIGRATE_ROLE, secrets.db_owner_password),
        )
    ]
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=SERVICE,
        description="Bootstrap the Reflex database and apply every migration (spec 3.1).",
    )
    parser.add_argument(
        "--rotate-login", action="store_true",
        help="print ALTER ROLE statements (SCRAM verifiers) for the postgres and "
             "reflex_migrate logins from the rendered secrets, for psql inside db "
             "over peer authentication (spec 11.5); connects to nothing",
    )
    args = parser.parse_args(argv)
    # stdout carries the SQL in --rotate-login mode, so the log lines go to stderr.
    logs.configure(SERVICE, stream=sys.stderr if args.rotate_login else None)
    settings = load_or_exit(load_settings)
    secrets = load_or_exit(load_migrate_secrets, settings)
    if args.rotate_login:
        try:
            statements = rotate_login_sql(secrets)
        except scram.ScramError as exc:
            config_exit(ConfigError(f"rotate-login: {exc}"))
        sys.stdout.write(statements)
        sys.stdout.flush()
        logs.log_event(log, "migrate_rotate_login_emitted",
                       roles=f"{SUPERUSER_ROLE},{MIGRATE_ROLE}")
        return 0
    try:
        paths = resolve_paths()
        check_verifier(secrets)
    except ConfigError as exc:
        config_exit(exc)
    try:
        migrate(settings, secrets, paths)
    except Exception as exc:  # any database or migration failure: exit 1, class only
        # The redaction filter masks every loaded secret value (reflex.logs).
        logs.log_event(log, "migrate_failed", logging.CRITICAL,
                       error=exc.__class__.__name__, detail=str(exc).splitlines()[0][:300]
                       if str(exc) else "")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
