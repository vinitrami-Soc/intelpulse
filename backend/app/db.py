"""Async engine/session plumbing. SQLite by default, Postgres in compose.

The schema is owned by Alembic (``app/migrations``): ``init_db`` brings any
database, new or from 1.x, to the newest migration.
"""
from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi import Depends
from sqlalchemy import Connection, event, inspect
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from .config import settings
from .siem import sql

logger = logging.getLogger(__name__)

MIGRATIONS = Path(__file__).resolve().parent / "migrations"
BASELINE = "0001"


def _normalise_url(url: str) -> str:
    """Resolve the default relative SQLite path against the backend directory."""
    prefix = "sqlite+aiosqlite:///./"
    if url.startswith(prefix):
        target = (Path(__file__).resolve().parent.parent / url[len(prefix):]).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        return f"sqlite+aiosqlite:///{target}"
    return url


engine = create_async_engine(_normalise_url(settings.database_url), future=True, pool_pre_ping=True)
if engine.dialect.name == "sqlite":
    @event.listens_for(engine.sync_engine, "connect")
    def _prepare_sqlite(connection, _record) -> None:
        sql.install(connection)
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")      # off by default, so ON DELETE CASCADE did nothing
        cursor.execute("PRAGMA journal_mode=WAL")     # a search can read while a batch is written
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA busy_timeout=10000")
        cursor.close()
SessionFactory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


def alembic_config(connection: Connection | None = None) -> Config:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    if connection is not None:
        config.attributes["connection"] = connection
    return config


def _upgrade(connection: Connection) -> None:
    """Bring the schema to the newest migration.

    A 1.x database already holds the baseline's tables, made by `create_all`,
    but no `alembic_version`: it is stamped at the baseline, so nothing is
    created twice and its rows stay where they are.
    """
    config = alembic_config(connection)
    tables = set(inspect(connection).get_table_names())
    if "alembic_version" not in tables and "cases" in tables:
        logger.info("a 1.x database: stamping migration %s before upgrading", BASELINE)
        command.stamp(config, BASELINE)
    command.upgrade(config, "head")


async def migrate(url: str) -> None:
    """Bring the database at `url` to the newest migration, on a connection of its own.

    Not one of the engine's: those enforce foreign keys on SQLite, where a migration rebuilds a
    table by dropping the old one, and dropping `cases` would then delete every row that points at it.
    """
    migrator = create_async_engine(_normalise_url(url), poolclass=NullPool)
    try:
        async with migrator.begin() as conn:
            await conn.run_sync(_upgrade)
    finally:
        await migrator.dispose()


async def init_db() -> None:
    await migrate(settings.database_url)
    logger.info("database ready: %s", engine.url.render_as_string(hide_password=True))


@asynccontextmanager
async def session_scope() -> AsyncIterator[AsyncSession]:
    session = SessionFactory()
    try:
        yield session
        await session.commit()
    except Exception:
        await session.rollback()
        raise
    finally:
        await session.close()


async def get_session() -> AsyncIterator[AsyncSession]:
    async with session_scope() as session:
        yield session


# A route's session: `db: AsyncSession = DB`. "function" commits when the route returns, before the answer
# is sent. Left to itself FastAPI commits after the answer and after any background task: a commit that
# failed had already been answered "saved", and a feed's refresh kept the audit log locked until it ended.
DB = Depends(get_session, scope="function")
