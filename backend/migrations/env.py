"""Alembic environment.

The URL comes from the application settings (``CHIMERA_DATABASE_URL``) rather
than from alembic.ini, so migrations run against exactly the database the app
uses and no credential is committed. Async drivers are translated to their sync
equivalents because Alembic runs synchronously.
"""

from __future__ import annotations

from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from chimera.core.config import get_settings
from chimera.infrastructure.db import orm  # noqa: F401  (registers tables on metadata)
from chimera.infrastructure.db.base import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata

settings = get_settings()
config.set_main_option("sqlalchemy.url", settings.sync_database_url())


def run_migrations_offline() -> None:
    context.configure(
        url=settings.sync_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        compare_type=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
