"""FastAPI shared dependencies."""

from backend.database.database import get_db

__all__ = ["get_db"]
