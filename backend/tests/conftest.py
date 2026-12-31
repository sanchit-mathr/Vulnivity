"""Pytest configuration and shared fixtures."""

import asyncio
import socket

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.database.database import Base, get_db
from backend.main import app

# In-memory SQLite for tests — isolated from the real database
TEST_DATABASE_URL = "sqlite+aiosqlite:///:memory:"

test_engine = create_async_engine(TEST_DATABASE_URL, echo=False)
TestSessionLocal = async_sessionmaker(
    bind=test_engine,
    class_=AsyncSession,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
)


@pytest.fixture(scope="session")
def event_loop():
    """Use a single event loop for the test session."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def public_dns(monkeypatch):
    # Test scope decisions independently of the machine's DNS configuration.
    def lookup(host, port):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    monkeypatch.setattr(socket, "gethostbyname", lambda host: "93.184.216.34")


@pytest_asyncio.fixture(scope="session", autouse=True)
async def setup_test_database():
    """Create all tables in the in-memory test database."""
    from backend.database import models  # noqa: F401
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest_asyncio.fixture
async def db_session():
    """Provide a test database session that rolls back after each test."""
    async with TestSessionLocal() as session:
        yield session
        await session.rollback()


@pytest_asyncio.fixture
async def client(db_session: AsyncSession):
    """AsyncClient wired to the FastAPI app with the test database injected.

    Auth is bypassed for tests: require_auth is overridden to return 'test-user'.
    """
    from backend.core.auth import require_auth
    from backend.core.rate_limiter import RateLimitMiddleware

    async def override_get_db():
        yield db_session

    async def override_require_auth() -> str:
        return "test-user"

    # Reset per-IP API middleware buckets so full test suite runs stay isolated
    middleware = getattr(app, "middleware_stack", None)
    while middleware is not None:
        if isinstance(middleware, RateLimitMiddleware):
            middleware._windows.clear()
        middleware = getattr(middleware, "app", None)

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[require_auth] = override_require_auth
    from typing import Any, cast

    async with AsyncClient(
        transport=ASGITransport(app=cast(Any, app)), base_url="http://test"
    ) as ac:
        yield ac
    app.dependency_overrides.clear()
