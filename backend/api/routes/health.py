"""Health check endpoints."""

import logging

from fastapi import APIRouter, Depends, Response
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.schemas import HealthResponse
from backend.database.database import get_db

logger = logging.getLogger("Vulnivity.api.health")
router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse, response_model_exclude_none=True)
async def health_check(response: Response, db: AsyncSession = Depends(get_db)) -> HealthResponse:
    """Return application health status."""
    db_status = "ok"
    try:
        await db.execute(text("SELECT 1"))
    except Exception as exc:
        logger.error("code=DB-HEALTH exception=%s", type(exc).__name__)
        db_status = "error"
        response.headers["X-Error-Code"] = "DB-HEALTH"

    return HealthResponse(
        status="ok" if db_status == "ok" else "degraded",
        version="0.4.0",
        database=db_status,
        error_code="DB-HEALTH" if db_status != "ok" else None,
    )
