"""Test fixtures: isolated SQLite file, no network, no API keys."""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

# one file for each pytest-xdist worker, so `pytest -n` runs the suite in parallel
TMP_DB = Path(tempfile.gettempdir()) / f"intelpulse-test-{os.environ.get('PYTEST_XDIST_WORKER', 'main')}.db"
# TEST_POSTGRES_URL (postgresql+asyncpg://user@host:port) runs the suite on Postgres instead: CI does both
POSTGRES = os.environ.get("TEST_POSTGRES_URL", "").rstrip("/")
PG_DATABASE = f"intelpulse_test_{os.environ.get('PYTEST_XDIST_WORKER', 'main')}"
os.environ["DATABASE_URL"] = f"{POSTGRES}/{PG_DATABASE}" if POSTGRES else f"sqlite+aiosqlite:///{TMP_DB}"
os.environ.pop("REDIS_URL", None)
# A fixed test key (32 bytes, base64): the server refuses to start without one.
os.environ["ENCRYPTION_KEY"] = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
os.environ.pop("ENCRYPTION_KEY_FILE", None)
# httpx keeps Secure cookies to itself over http://; browsers would send them on localhost.
os.environ["COOKIE_SECURE"] = "false"
for key in ("ABUSEIPDB_API_KEY", "OTX_API_KEY", "GREYNOISE_API_KEY", "ABUSECH_AUTH_KEY"):
    os.environ.pop(key, None)

import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from alembic import command  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import create_async_engine  # noqa: E402

from app.db import alembic_config, engine, init_db, session_scope  # noqa: E402
from app.main import app  # noqa: E402
from app.models import DEFAULT_WORKSPACE_ID, DEFAULT_WORKSPACE_NAME, AuditHead, Base, User, Workspace  # noqa: E402
from app.platform import accounts, auth  # noqa: E402
from app.platform.audit import GENESIS  # noqa: E402
from app.platform.box import server_box  # noqa: E402
from app.platform.deps import SESSION_COOKIE, login_throttle  # noqa: E402
from app.security import limiter  # noqa: E402


@pytest.fixture(scope="session")
def anyio_backend() -> str:
    return "asyncio"


def _build_at_head(connection) -> None:
    """The models' schema, stamped at the newest migration. Faster than running
    every migration for every test; tests/test_platform_migrations.py proves the
    migrations build exactly this schema."""
    Base.metadata.create_all(connection)
    # what migration 0002 inserts: the organization every pre-v2 row belongs to
    connection.execute(Workspace.__table__.insert().values(
        id=DEFAULT_WORKSPACE_ID, name=DEFAULT_WORKSPACE_NAME, kind="organization"))
    command.stamp(alembic_config(connection), "head")


TEMPLATE_DB = TMP_DB.with_suffix(".template.db")
TEMPLATE_DB.unlink(missing_ok=True)   # last run's schema is not this one's


async def _clean_postgres() -> None:
    """The test database: made by the migrations once for each run, then emptied for each test."""
    if not getattr(_clean_postgres, "ready", False):
        admin = create_async_engine(f"{POSTGRES}/postgres", isolation_level="AUTOCOMMIT")
        async with admin.connect() as conn:
            await conn.execute(text(f"DROP DATABASE IF EXISTS {PG_DATABASE} WITH (FORCE)"))
            await conn.execute(text(f"CREATE DATABASE {PG_DATABASE}"))
        await admin.dispose()
        await init_db()
        _clean_postgres.ready = True
    tables = ", ".join(f'"{t.name}"' for t in Base.metadata.sorted_tables)
    async with engine.begin() as conn:
        await conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
        # the two rows the migrations make
        await conn.execute(Workspace.__table__.insert().values(name=DEFAULT_WORKSPACE_NAME, kind="organization"))
        await conn.execute(AuditHead.__table__.insert().values(id=1, hash=GENESIS, count=0))


@pytest_asyncio.fixture
async def clean_db():
    """A new database for each test: built once, then copied, which is a hundred times faster."""
    await engine.dispose()
    if POSTGRES:
        await _clean_postgres()
    else:
        if not TEMPLATE_DB.exists():
            TMP_DB.unlink(missing_ok=True)
            async with engine.begin() as conn:
                await conn.run_sync(_build_at_head)
            await engine.dispose()
            shutil.copyfile(TMP_DB, TEMPLATE_DB)
        shutil.copyfile(TEMPLATE_DB, TMP_DB)
    yield
    await engine.dispose()


@pytest_asyncio.fixture
async def client(clean_db):
    """The API as the owner of the default organization, signed in. Tests of signing in itself, and of
    API tokens, use `browser`, which sends nothing."""
    await init_db()
    login_throttle.clear()
    limiter._hits.clear()
    async with session_scope() as db:
        # no password anyone knows: hashing one for every test would take longer than the tests
        user = User(workspace_id=DEFAULT_WORKSPACE_ID, username="tester", display_name="Tester", password_hash="!", role="admin", owner=True)
        db.add(user)
        await db.flush()
        cookie, session = await auth.open_session(db, user)
        csrf = session.csrf_token
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", headers={"X-CSRF-Token": csrf},
                           cookies={SESSION_COOKIE: cookie}) as async_client:
        yield async_client


@pytest_asyncio.fixture
async def browser(clean_db):
    """The API as a browser calls it: no credentials but the cookies it is given."""
    await init_db()
    login_throttle.clear()
    limiter._hits.clear()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://localhost") as async_client:
        yield async_client


PASSWORD = "correct horse battery staple"


class Accounts:
    """People and workspaces for the v2 tests, made the way the server makes them."""

    def __init__(self) -> None:
        self._clients: list[AsyncClient] = []

    async def code(self) -> str | None:
        async with session_scope() as db:
            return await accounts.setup_code(db, server_box())

    async def set_up(self, username: str = "owner", organization: str = "Acme SOC") -> AsyncClient:
        """The owner's account through POST /api/setup; returns the owner, signed in."""
        client = self._client()
        response = await client.post("/api/setup", json={
            "code": await self.code(), "username": username, "password": PASSWORD,
            "organization": organization,
        })
        assert response.status_code == 201, response.text
        client.headers["X-CSRF-Token"] = response.json()["csrf"]
        return client

    async def workspace(self, name: str, kind: str = "organization") -> int:
        async with session_scope() as db:
            row = Workspace(name=name, kind=kind)
            db.add(row)
            await db.flush()
            return row.id

    async def member(self, username: str, *, role: str = "analyst",
                     workspace_id: int = DEFAULT_WORKSPACE_ID) -> None:
        async with session_scope() as db:
            await auth.create_user(db, username, PASSWORD, role=role, workspace_id=workspace_id)

    async def signed_in(self, username: str) -> AsyncClient:
        """A browser of its own (its own cookie jar), signed in, sending its CSRF token."""
        client = self._client()
        response = await client.post("/api/session", json={"username": username, "password": PASSWORD})
        assert response.status_code == 200, response.text
        client.headers["X-CSRF-Token"] = response.json()["csrf"]
        return client

    async def token(self, admin: AsyncClient, scope: str, name: str = "script") -> AsyncClient:
        """A script holding a new API token of this scope, made by `admin`."""
        response = await admin.post("/api/tokens", json={"name": name, "scope": scope})
        assert response.status_code == 201, response.text
        client = self._client()
        client.headers["Authorization"] = f"Bearer {response.json()['token']}"
        return client

    def _client(self) -> AsyncClient:
        client = AsyncClient(transport=ASGITransport(app=app), base_url="http://localhost")
        self._clients.append(client)
        return client

    async def close(self) -> None:
        for client in self._clients:
            await client.aclose()


@pytest_asyncio.fixture
async def people(browser):
    made = Accounts()
    yield made
    await made.close()
