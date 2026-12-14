"""Alembic environment for Reflex (spec 3.1).

``reflex-migrate`` (``reflex.migrate.main``) supplies the connection in
``config.attributes["connection"]``: a SQLAlchemy connection logged in as
``reflex_migrate`` whose session has already run ``SET ROLE reflex_owner``, so
every object a migration creates is owned by ``reflex_owner``. This file
refuses to run without that connection, and refuses offline (SQL-script) mode,
because the migrations must execute under the owning role.

The version table lives in schema ``reflex`` (``reflex.alembic_version``,
granted SELECT to ``reflex_app`` in spec 3.4).
"""

from __future__ import annotations

from alembic import context

OWNER_ROLE = "reflex_owner"
VERSION_TABLE_SCHEMA = "reflex"

config = context.config


def run_migrations_online() -> None:
    connection = config.attributes.get("connection")
    if connection is None:
        raise RuntimeError(
            "Reflex migrations run only through reflex-migrate, which supplies the connection"
        )
    current = connection.exec_driver_sql("SELECT current_user").scalar_one()
    if current != OWNER_ROLE:
        raise RuntimeError(f"migrations must run as {OWNER_ROLE} (SET ROLE), not as {current}")
    context.configure(
        connection=connection,
        target_metadata=None,
        version_table_schema=VERSION_TABLE_SCHEMA,
        transaction_per_migration=False,
    )
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    raise RuntimeError("offline mode is not supported: migrations must run under SET ROLE")
run_migrations_online()
