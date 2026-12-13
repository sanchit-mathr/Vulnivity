"""
Vulnivity FastAPI application entry point.
Binds to 127.0.0.1 by default.
"""

import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.config import settings
from backend.core.logging_config import configure_logging
from backend.core.job_manager import get_job_manager
from backend.core.rate_limiter import RateLimitMiddleware
from backend.database.database import init_db, AsyncSessionLocal

logger = logging.getLogger("Vulnivity.main")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    # --- Startup ---
    settings.ensure_directories()
    configure_logging(
        log_level=settings.log_level,
        logs_dir=settings.logs_dir,
        max_bytes=settings.log_max_bytes,
        backup_count=settings.log_backup_count,
    )
    logger.info("Starting Vulnivity v0.4.0")
    await init_db()
    logger.info("Database initialized")

    # Recover stale jobs from any previous unclean shutdown
    from backend.core.recovery import recover_stale_jobs
    async with AsyncSessionLocal() as session:
        recovered = await recover_stale_jobs(session)
    if recovered:
        logger.warning("Recovered %d stale job(s) from previous session", recovered)

    yield

    # --- Shutdown ---
    logger.info("Shutting down — canceling running jobs")
    jm = get_job_manager()
    await jm.cancel_all()
    logger.info("Vulnivity shutting down")


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        description=(
            "Local-first Web Application Vulnerability Assessment "
            "and Penetration Testing Platform"
        ),
        version="0.4.0",
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    # CORS — localhost origins only
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Rate limiting — 300 API requests per 60 seconds per IP
    app.add_middleware(RateLimitMiddleware, requests_per_window=300, window_seconds=60)

    # Register routes
    from backend.api.routes.health import router as health_router
    from backend.api.routes.tools import router as tools_router
    from backend.api.routes.assessments import router as assessments_router
    from backend.api.routes.findings import router as findings_router
    from backend.api.routes.scans import router as scans_router
    from backend.api.routes.scope import router as scope_router
    from backend.api.routes.settings import router as settings_router
    from backend.api.routes.progress import router as progress_router, stream_router
    from backend.api.routes.reconnaissance import router as recon_router
    from backend.api.routes.evidence import router as evidence_router
    from backend.api.routes.cve import router as cve_router
    from backend.api.routes.reports import router as reports_router
    from backend.api.routes.auth import router as auth_router
    from backend.api.routes.comparison import router as comparison_router
    from backend.core.auth import require_auth
    from fastapi import Depends as _Depends

    _auth_dep = [_Depends(require_auth)]

    prefix = "/api/v1"
    # Health and auth are public; all other routers require a valid JWT
    app.include_router(health_router, prefix=prefix)
    app.include_router(auth_router, prefix=prefix)
    app.include_router(tools_router, prefix=prefix, dependencies=_auth_dep)
    app.include_router(assessments_router, prefix=prefix, dependencies=_auth_dep)
    app.include_router(findings_router, prefix=prefix, dependencies=_auth_dep)
    app.include_router(scans_router, prefix=prefix, dependencies=_auth_dep)
    app.include_router(scope_router, prefix=prefix, dependencies=_auth_dep)
    app.include_router(settings_router, prefix=prefix, dependencies=_auth_dep)
    app.include_router(stream_router, prefix=prefix)
    app.include_router(progress_router, prefix=prefix, dependencies=_auth_dep)
    app.include_router(recon_router, prefix=prefix, dependencies=_auth_dep)
    app.include_router(evidence_router, prefix=prefix, dependencies=_auth_dep)
    app.include_router(cve_router, prefix=prefix, dependencies=_auth_dep)
    app.include_router(reports_router, prefix=prefix, dependencies=_auth_dep)
    app.include_router(comparison_router, prefix=prefix, dependencies=_auth_dep)

    @app.exception_handler(Exception)
    async def generic_exception_handler(request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled exception: %s", exc, exc_info=True)
        return JSONResponse(
            status_code=500,
            content={"detail": "An internal error occurred. Check server logs for details."},
        )

    return app


app = create_app()
