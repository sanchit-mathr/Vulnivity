"""
Database engine and session management.
Uses SQLAlchemy async with aiosqlite for SQLite.
"""

import logging
from collections.abc import AsyncGenerator

from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from backend.config import settings

engine = create_async_engine(
    settings.database_url,
    echo=settings.debug,
    connect_args={"check_same_thread": False},
)


@event.listens_for(engine.sync_engine, "connect")
def _configure_sqlite_connection(dbapi_connection, _connection_record) -> None:
    """Enforce SQLite foreign keys, WAL concurrent reads, and lock tolerance."""
    if engine.dialect.name != "sqlite":
        return
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA busy_timeout=15000")
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
        except Exception as exc:
            # Transient lock during connect (e.g. concurrent writer/OneDrive); keep busy_timeout active.
            logging.getLogger("Vulnivity.database").debug(
                "Could not enable SQLite WAL mode on connect: %s", type(exc).__name__
            )
    finally:
        cursor.close()

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    """Shared declarative base for all ORM models."""
    pass


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency that provides a database session per request."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def init_db() -> None:
    """Run Alembic migrations to head. Called at application startup."""
    import asyncio

    def _run_alembic_upgrade() -> None:
        from pathlib import Path

        from alembic import command as alembic_command
        from alembic.config import Config

        # Locate alembic.ini relative to this file: vulnivity/alembic.ini
        alembic_ini = Path(__file__).resolve().parent.parent.parent / "alembic.ini"
        alembic_cfg = Config(str(alembic_ini))
        # Embedded migrations must preserve the server's logging handlers.
        alembic_cfg.attributes["preserve_logging"] = True
        alembic_command.upgrade(alembic_cfg, "head")

    await asyncio.to_thread(_run_alembic_upgrade)
