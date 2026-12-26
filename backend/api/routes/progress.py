"""
Assessment progress endpoints.

GET  /assessments/{id}/progress  — JSON snapshot (for polling)
WS   /assessments/{id}/ws        — WebSocket stream (pushed every 2 s while running)
"""

import asyncio
import json
import logging
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect
from sqlalchemy import select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.auth import SESSION_COOKIE_NAME, require_auth_token
from backend.core.event_manager import (
    job_error_code,
    mapping_summary,
    public_message,
    public_operations,
)
from backend.core.job_manager import get_job_manager
from backend.database.database import AsyncSessionLocal, get_db
from backend.database.models import (
    ActivityLog,
    Assessment,
    AssessmentStatus,
    EventSeverity,
    JobStatus,
    ScanJob,
)

logger = logging.getLogger("Vulnivity.api.progress")
router = APIRouter(tags=["Progress"])
stream_router = APIRouter()

_PHASE_LABELS = [
    "Scope Validation",
    "Reconnaissance",
    "Technology Detection",
    "Endpoint Mapping",
    "Configuration Assessment",
    "Vulnerability Assessment",
    "Result Normalization",
    "Validation Review",
    "Assessment Completion",
]


async def _build_progress(assessment_id: str, db: AsyncSession) -> dict:
    assessment = await db.get(Assessment, assessment_id)
    if assessment is None:
        return {"error": "Assessment not found"}

    jobs_result = await db.execute(
        select(ScanJob)
        .where(ScanJob.assessment_id == assessment_id)
        .order_by(ScanJob.created_at, ScanJob.id)
    )
    jobs = list(jobs_result.scalars().all())

    logs_result = await db.execute(
        select(ActivityLog)
        .where(ActivityLog.assessment_id == assessment_id)
        .order_by(ActivityLog.timestamp.desc(), ActivityLog.id.desc())
        .limit(20)
    )
    recent_logs = list(reversed(logs_result.scalars().all()))

    completed = sum(1 for j in jobs if j.status == JobStatus.COMPLETED)
    failed    = sum(1 for j in jobs if j.status == JobStatus.FAILED)
    skipped   = sum(1 for j in jobs if j.status == JobStatus.SKIPPED)
    pending   = sum(1 for j in jobs if j.status == JobStatus.PENDING)
    running   = sum(1 for j in jobs if j.status == JobStatus.RUNNING)

    current_phase = next(
        (j.module_name.replace("_", " ").title() for j in jobs if j.status == JobStatus.RUNNING and j.module_name != "orchestrator"),
        None,
    )

    elapsed_seconds = None
    if assessment.started_at:
        end = assessment.completed_at or datetime.now(UTC)
        start = assessment.started_at
        if start.tzinfo is None:
            start = start.replace(tzinfo=UTC)
        if end.tzinfo is None:
            end = end.replace(tzinfo=UTC)
        elapsed_seconds = round((end - start).total_seconds(), 1)

    # Find orchestrator job id to check live asyncio task status
    orchestrator_job_id = next(
        (j.id for j in jobs if j.module_name == "orchestrator"), None
    )
    jm = get_job_manager()

    return {
        "assessment_id": assessment_id,
        "assessment_code": assessment.assessment_code,
        "updated_at": assessment.updated_at.isoformat(),
        "name": assessment.name,
        "target_url": public_message(assessment.target_url),
        "status": assessment.status,
        "scan_profile": assessment.scan_profile,
        "current_phase": current_phase,
        "phase_labels": _PHASE_LABELS,
        "started_at": assessment.started_at.isoformat() if assessment.started_at else None,
        "completed_at": assessment.completed_at.isoformat() if assessment.completed_at else None,
        "elapsed_seconds": elapsed_seconds,
        "jobs": {
            "completed": completed,
            "failed": failed,
            "skipped": skipped,
            "pending": pending,
            "running": running,
            "total": len(jobs),
        },
        "job_details": [
            {
                "id": j.id,
                "module": j.module_name,
                "tool": j.tool_name,
                "exit_code": j.exit_code,
                "status": j.status,
                "started_at": j.started_at.isoformat() if j.started_at else None,
                "completed_at": j.completed_at.isoformat() if j.completed_at else None,
                "duration_seconds": j.duration_seconds,
                "error_code": job_error_code(j),
                "operations": public_operations(j),
                "result_summary": mapping_summary(j.configuration_snapshot),
                "error": public_message(j.error_message) if j.error_message else None,
            }
            for j in jobs
        ],
        "last_activity_at": recent_logs[-1].timestamp.isoformat() if recent_logs else None,
        "recent_logs": [
            {
                "id": log.id,
                "assessment_id": log.assessment_id,
                "job_id": log.job_id,
                "event_type": log.event_type,
                "message": public_message(log.message),
                "severity": log.severity,
                "timestamp": log.timestamp.isoformat(),
            }
            for log in recent_logs
        ],
        "is_live": jm.is_running(orchestrator_job_id) if orchestrator_job_id else False,
    }


@router.get("/assessments/{assessment_id}/progress")
async def get_progress(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Polling endpoint — returns a full progress snapshot. Poll every 2–5 s while running."""
    if not await db.get(Assessment, assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")
    return await _build_progress(assessment_id, db)


@stream_router.websocket("/assessments/{assessment_id}/ws")
async def progress_websocket(assessment_id: str, websocket: WebSocket) -> None:
    """
    WebSocket stream — pushes progress JSON every 2 s while running.
    Closes automatically when the assessment reaches a terminal state.
    """
    await websocket.accept()
    # Browser sockets use either the HttpOnly session cookie forwarded on upgrade
    # or an explicit token sent in the first frame (API/test clients).
    try:
        first_frame = await asyncio.wait_for(websocket.receive_text(), timeout=5)
        token = first_frame or websocket.cookies.get(SESSION_COOKIE_NAME) or ""
        while True:
            await require_auth_token(token)
            async with AsyncSessionLocal() as db:
                snapshot = await _build_progress(assessment_id, db)

            if "error" in snapshot:
                logger.warning("code=WS-4404 assessment=%s", assessment_id)
                await websocket.close(code=4404)
                return
            await websocket.send_text(json.dumps(snapshot, default=str))

            terminal = {
                AssessmentStatus.COMPLETED,
                AssessmentStatus.FAILED,
                AssessmentStatus.CANCELED,
                AssessmentStatus.ARCHIVED,
            }
            if websocket.query_params.get("watch") != "1":
                terminal.add(AssessmentStatus.PENDING)
            if snapshot.get("status") in terminal:
                await websocket.close()
                return

            await asyncio.sleep(2)

    except (TimeoutError, HTTPException, KeyError):
        logger.warning("code=WS-4401 assessment=%s", assessment_id)
        await websocket.close(code=4401)
    except WebSocketDisconnect:
        logger.info("WebSocket disconnected for assessment %s", assessment_id)
    except Exception as exc:
        logger.error("code=WS-1011 assessment=%s exception=%s", assessment_id, type(exc).__name__)
        try:
            await websocket.close(code=1011)
        except (RuntimeError, WebSocketDisconnect):
            logger.debug("Activity socket already closed")


@router.get("/assessments/{assessment_id}/activity")
async def activity_history(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
    severity: Annotated[list[EventSeverity] | None, Query()] = None,
    event_type: Annotated[list[str] | None, Query()] = None,
    phase: Annotated[list[str] | None, Query()] = None,
    tool: Annotated[list[str] | None, Query()] = None,
    finding_id: str | None = Query(None, min_length=1, max_length=36),
    before: str | None = Query(None, min_length=1, max_length=36),
    since: datetime | None = None,
    until: datetime | None = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
) -> dict:
    if await db.get(Assessment, assessment_id) is None:
        raise HTTPException(404, "Assessment not found")
    from sqlalchemy import func
    event_tool = func.coalesce(ActivityLog.details["tool"].as_string(), ScanJob.tool_name)
    query = select(ActivityLog, ScanJob.module_name, event_tool).outerjoin(
        ScanJob, (ScanJob.id == ActivityLog.job_id) & (ScanJob.assessment_id == assessment_id)
    ).where(ActivityLog.assessment_id == assessment_id)
    filter_pairs: tuple[tuple[Any, Any], ...] = (
        (ActivityLog.severity, severity),
        (ActivityLog.event_type, event_type),
        (ScanJob.module_name, phase),
        (event_tool, tool),
    )
    for column, raw_values in filter_pairs:
        if raw_values:
            values = [raw_values] if isinstance(raw_values, str | EventSeverity) else raw_values
            for value in values:
                if isinstance(value, str) and not (1 <= len(value) <= 100):
                    raise HTTPException(422, "Invalid activity filter value")
            query = query.where(column == values[0] if len(values) == 1 else column.in_(values))
    if finding_id:
        query = query.where(ActivityLog.details["finding_id"].as_string() == finding_id)

    def utc(value: datetime) -> datetime:
        return value.astimezone(UTC).replace(tzinfo=None) if value.tzinfo else value

    if since and until and utc(since) > utc(until):
        raise HTTPException(422, "Start time must precede end time")
    if since:
        query = query.where(ActivityLog.timestamp >= utc(since))
    if until:
        query = query.where(ActivityLog.timestamp <= utc(until))
    if before:
        anchor = await db.get(ActivityLog, before)
        if skip or anchor is None or anchor.assessment_id != assessment_id:
            raise HTTPException(422, "Invalid activity cursor")
        query = query.where(tuple_(ActivityLog.timestamp, ActivityLog.id) < (anchor.timestamp, anchor.id))
    rows = (await db.execute(query.order_by(
        ActivityLog.timestamp.desc(), ActivityLog.id.desc()
    ).offset(skip).limit(limit + 1))).all()
    return {
        "has_more": len(rows) > limit,
        "items": [
            {"id": log.id, "assessment_id": log.assessment_id, "job_id": log.job_id,
             "details": log.details, "event_type": log.event_type, "timestamp": log.timestamp,
             "severity": log.severity, "message": public_message(log.message),
             "phase": module, "tool": tool_name}
            for log, module, tool_name in rows[:limit]
        ],
    }
