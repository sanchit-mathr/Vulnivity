"""
Database engine and session management.
Uses SQLAlchemy async with aiosqlite for SQLite.
"""

from collections.abc import AsyncGenerator

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from backend.config import settings

engine = create_async_engine(
    settings.database_url,
    echo=settings.debug,
    connect_args={"check_same_thread": False},
)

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
    import subprocess
    import sys

    def _run_alembic_upgrade() -> None:
        from alembic.config import Config
        from alembic import command as alembic_command
        from pathlib import Path

        # Locate alembic.ini relative to this file: vulnivity/alembic.ini
        alembic_ini = Path(__file__).resolve().parent.parent.parent / "alembic.ini"
        alembic_cfg = Config(str(alembic_ini))
        # Embedded migrations must preserve the server's logging handlers.
        alembic_cfg.attributes["preserve_logging"] = True
        alembic_command.upgrade(alembic_cfg, "head")

    await asyncio.to_thread(_run_alembic_upgrade)
