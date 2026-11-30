"""Async engine, session factory, and the declarative base.

SQLite (aiosqlite) for dev/test, PostgreSQL (asyncpg) for production, from the
same models. The few places that behaviour must differ -- SQLite needs
``PRAGMA foreign_keys=ON`` per connection and does not take a pool size -- are
handled here so nothing above the repository layer knows which database it is
talking to.

JSON columns use a portable type that is ``JSONB`` on PostgreSQL (indexable,
binary) and falls back to ``JSON`` text on SQLite, so the rich payloads
(adapter specs, evidence spans, adjudication trails) are first-class on the
production database without a second schema.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.types import JSON

from chimera.core.config import Settings


class Base(DeclarativeBase):
    type_annotation_map = {dict: JSON, list: JSON}


def _is_sqlite(url: str) -> bool:
    return url.startswith("sqlite")


def create_engine(settings: Settings) -> AsyncEngine:
    url = settings.database_url
    if _is_sqlite(url):
        engine = create_async_engine(
            url,
            echo=settings.db_echo,
            future=True,
            connect_args={"check_same_thread": False},
        )

        @event.listens_for(engine.sync_engine, "connect")
        def _sqlite_pragmas(dbapi_connection, _record):  # pragma: no cover - driver glue
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()

        return engine

    # PostgreSQL (asyncpg). Configured to work out of the box with managed,
    # connection-pooled providers like Neon / Supabase (PgBouncer in
    # transaction mode):
    #   * ssl="prefer" -> uses TLS when the server requires it (Neon does) and
    #     falls back to plaintext for a local database, so one setting fits both;
    #   * statement_cache_size=0 + per-connection unique prepared-statement names
    #     avoid the "prepared statement already exists" errors that PgBouncer's
    #     transaction pooling otherwise causes;
    #   * pool_pre_ping + a short recycle tolerate the pooler closing idle
    #     connections.
    from uuid import uuid4

    connect_args: dict = {
        "ssl": "prefer",
        "statement_cache_size": 0,
        "prepared_statement_name_func": lambda: f"__chimera_{uuid4().hex}__",
        "server_settings": {"application_name": settings.service_name},
    }
    return create_async_engine(
        url,
        echo=settings.db_echo,
        future=True,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_timeout=settings.db_pool_timeout,
        pool_pre_ping=True,
        pool_recycle=300,
        connect_args=connect_args,
    )


class Database:
    """Owns the engine and the session factory for the process."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._engine = create_engine(settings)
        self._sessionmaker = async_sessionmaker(
            self._engine, expire_on_commit=False, autoflush=False, class_=AsyncSession
        )

    @property
    def engine(self) -> AsyncEngine:
        return self._engine

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """A session scoped to a unit of work; commits on success, rolls back on error."""
        session = self._sessionmaker()
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()

    @asynccontextmanager
    async def begin(self) -> AsyncIterator[AsyncSession]:
        async with self._sessionmaker() as session:
            async with session.begin():
                yield session

    @staticmethod
    def _load_models() -> None:
        # Importing the ORM module registers every table on ``Base.metadata``.
        # Done lazily here (function scope avoids a circular import, since orm
        # imports Base) so ``create_all`` works no matter which entrypoint calls
        # it -- the CLI's ``init-db``, the app lifespan, or a test -- without the
        # caller having to remember to import the models first.
        from chimera.infrastructure.db import orm  # noqa: F401

    async def create_all(self) -> None:
        self._load_models()
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def drop_all(self) -> None:
        self._load_models()
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)

    async def dispose(self) -> None:
        await self._engine.dispose()
