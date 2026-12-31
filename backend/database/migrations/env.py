import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

# Alembic Config object — provides access to values in alembic.ini.
config = context.config

# Set up Python logging from the ini file.
if config.config_file_name is not None and not config.attributes.get("preserve_logging"):
    fileConfig(config.config_file_name)

# Import the SQLAlchemy Base and register all models so autogenerate can see them.
import backend.database.models  # noqa: F401, E402 — registers all models with Base
from backend.database.database import Base  # noqa: E402

target_metadata = Base.metadata

# Resolve the database URL from the environment (or the app settings) at migration
# time.  Alembic uses a synchronous engine, so the aiosqlite driver is replaced with
# the plain sqlite driver.
def _get_url() -> str:
    # Prefer DATABASE_URL from environment so CI/CD can override it.
    url = os.environ.get("DATABASE_URL")
    if not url:
        try:
            from backend.config import settings
            url = settings.database_url
        except Exception:
            url = "sqlite:///./data/database/vulnivity.db"
    # Convert async driver (aiosqlite) to sync for Alembic.
    return url.replace("sqlite+aiosqlite://", "sqlite://")


def run_migrations_offline() -> None:
    """Run migrations without an active DB connection (outputs SQL to stdout)."""
    url = _get_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        render_as_batch=url.startswith("sqlite"),
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations against a live database connection."""
    # Override the URL from alembic.ini with the resolved one.
    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = _get_url()

    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            render_as_batch=connection.dialect.name == "sqlite",
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
