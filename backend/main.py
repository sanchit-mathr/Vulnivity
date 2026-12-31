"""
Vulnivity FastAPI application entry point.
Local application lifecycle and request diagnostics.
"""

import asyncio
import logging
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException

from backend.config import settings
from backend.core.auth import _sync_revocation_state, ensure_persistent_signing_key
from backend.core.event_manager import public_message
from backend.core.job_manager import get_job_manager
from backend.core.logging_config import cleanup_old_logs, configure_logging, request_id
from backend.core.rate_limiter import RateLimitMiddleware
from backend.database.database import AsyncSessionLocal, engine, init_db

logger = logging.getLogger("Vulnivity.main")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    # --- Startup ---
    settings.ensure_directories()
    ensure_persistent_signing_key()
    configure_logging(
        log_level=settings.log_level,
        logs_dir=settings.logs_dir,
        max_bytes=settings.log_max_bytes,
        backup_count=settings.log_backup_count,
    )
    logger.info("Starting Vulnivity v0.4.0")
    try:
        await init_db()
    except Exception as exc:
        logger.error("code=STARTUP-DB exception=%s", type(exc).__name__)
        raise
    logger.info("Database initialized")

    # Recover stale jobs and hydrate auth revocation state
    from backend.core.recovery import recover_stale_jobs
    try:
        async with AsyncSessionLocal() as session:
            recovered = await recover_stale_jobs(session)
            await _sync_revocation_state(session)
    except Exception as exc:
        logger.error("code=STARTUP-RECOVERY exception=%s", type(exc).__name__)
        raise
    if recovered:
        logger.warning("Recovered %d stale job(s) from previous session", recovered)

    # Start 1-minute worker responsiveness watchdog
    get_job_manager().start_watchdog(AsyncSessionLocal, interval_seconds=60.0)

    # Apply effective retention policies and optional CVE auto-update on startup
    cve_task: asyncio.Task[None] | None = None
    try:
        from sqlalchemy import select

        from backend.core.evidence_manager import cleanup_old_evidence
        from backend.core.settings_service import get_effective_settings
        from backend.database.models import Evidence

        async with AsyncSessionLocal() as session:
            effective = await get_effective_settings(session)
            log_days = int(effective.get("log_retention_days", 30))
            ev_days = int(effective.get("evidence_retention_days", 365))
            cve_auto = bool(effective.get("cve_auto_update", False))

            cleanup_old_logs(settings.logs_dir, log_days)
            removed_rel = cleanup_old_evidence(settings.evidence_dir, ev_days)
            if removed_rel:
                removed_set = set(removed_rel)
                ev_rows = (await session.execute(select(Evidence).where(Evidence.file_path.is_not(None)))).scalars().all()
                for row in ev_rows:
                    if row.file_path and row.file_path.replace("\\", "/") in removed_set:
                        row.file_path = None
                await session.commit()

        if cve_auto:
            async def _auto_update_kev() -> None:
                try:
                    from backend.modules.cve_intelligence.cisa_kev_client import update_kev_catalog
                    count, source = await update_kev_catalog()
                    logger.info("Startup CVE auto-update finished: %d entries (%s)", count, source)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning("Startup CVE auto-update skipped: %s", type(exc).__name__)

            cve_task = asyncio.create_task(_auto_update_kev(), name="startup-cve-auto-update")
    except Exception as exc:
        logger.warning("Startup settings maintenance skipped: %s", type(exc).__name__)

    try:
        yield
    finally:
        if cve_task is not None and not cve_task.done():
            cve_task.cancel()
            try:
                await cve_task
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                logger.debug("Startup CVE auto-update cleanup skipped: %s", type(exc).__name__)
        logger.info("Shutting down - stopping watchdog and canceling running jobs")
        try:
            await get_job_manager().stop_watchdog()
            await get_job_manager().cancel_all()
        finally:
            try:
                from backend.core.tool_manager import get_zap_adapter
                get_zap_adapter().stop_daemon()
            except Exception as exc:
                logger.debug("ZAP daemon cleanup skipped: %s", type(exc).__name__)
            await engine.dispose()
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
        expose_headers=["X-Request-ID", "X-Error-Code"],
    )

    # Rate limiting — 300 API requests per 60 seconds per IP
    app.add_middleware(RateLimitMiddleware, requests_per_window=300, window_seconds=60)

    # Register routes
    from fastapi import Depends as _Depends

    from backend.api.routes.assessments import router as assessments_router
    from backend.api.routes.auth import router as auth_router
    from backend.api.routes.comparison import router as comparison_router
    from backend.api.routes.cve import router as cve_router
    from backend.api.routes.evidence import router as evidence_router
    from backend.api.routes.findings import router as findings_router
    from backend.api.routes.health import router as health_router
    from backend.api.routes.progress import router as progress_router
    from backend.api.routes.progress import stream_router
    from backend.api.routes.reconnaissance import router as recon_router
    from backend.api.routes.reports import router as reports_router
    from backend.api.routes.scans import router as scans_router
    from backend.api.routes.scope import router as scope_router
    from backend.api.routes.settings import router as settings_router
    from backend.api.routes.tools import router as tools_router
    from backend.core.auth import require_auth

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

    def error_response(request, status, detail, *, code=None, headers=None):
        endpoint = request.scope.get("endpoint")
        area = getattr(endpoint, "__module__", "api").split(".")[-1].upper()
        if not area.isalnum():
            area = "API"
        code = code or f"{area}-{status}"
        return JSONResponse(
            status_code=status,
            content={"detail": detail, "error_code": code, "request_id": request_id.get()},
            headers={**(headers or {}), "X-Error-Code": code},
        )

    @app.exception_handler(HTTPException)
    async def http_error(request, exc):
        detail = public_message(exc.detail) if isinstance(exc.detail, str) else "Request rejected."
        return error_response(request, exc.status_code, detail, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        # Validation errors may contain the entire submitted payload, including secrets.
        issues = [{"loc": item["loc"], "type": item["type"],
                   "msg": public_message(item["msg"])} for item in exc.errors()[:10]]
        return error_response(request, 422, issues)

    @app.middleware("http")
    async def request_diagnostics(request, call_next):
        token = request_id.set(uuid4().hex)
        started = time.monotonic()
        try:
            try:
                response = await call_next(request)
            except Exception as exc:
                if isinstance(exc, SQLAlchemyError):
                    code, reason = "DB-ERROR", "The database operation failed."
                elif isinstance(exc, TimeoutError):
                    code, reason = "APP-TIMEOUT", "The operation timed out."
                elif isinstance(exc, OSError):
                    code, reason = "APP-IO", "The application could not complete an I/O operation."
                else:
                    code, reason = "APP-UNEXPECTED", "Unexpected application error."
                frame = exc.__traceback__
                while frame and frame.tb_next:
                    frame = frame.tb_next
                logger.error("code=%s exception=%s function=%s line=%s", code, type(exc).__name__,
                             frame.tb_frame.f_code.co_name if frame else "-", frame.tb_lineno if frame else "-")
                response = error_response(request, 500, reason, code=code)
            response.headers["X-Request-ID"] = request_id.get()
            status = response.status_code
            route = getattr(request.scope.get("route"), "path", "unmatched")
            level = logging.INFO
            if status >= 500 or response.headers.get("X-Error-Code") == "DB-HEALTH":
                level = logging.ERROR
            elif status >= 400:
                level = logging.WARNING
            elif route == "/api/v1/health" and status == 200 and not response.headers.get("X-Error-Code"):
                level = logging.DEBUG
            logger.log(level, "method=%s route=%s status=%d code=%s duration_ms=%.1f",
                       request.method, route, status, response.headers.get("X-Error-Code", "-"),
                       (time.monotonic() - started) * 1000)
            return response
        finally:
            request_id.reset(token)

    return app


app = create_app()
