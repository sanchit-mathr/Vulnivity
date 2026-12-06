"""
Assessment progress endpoints.

GET  /assessments/{id}/progress  — JSON snapshot (for polling)
WS   /assessments/{id}/ws        — WebSocket stream (pushed every 2 s while running)
"""

import asyncio
import json
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.job_manager import get_job_manager
from backend.database.database import get_db, AsyncSessionLocal
from backend.database.models import (
    ActivityLog,
    AssessmentStatus,
    JobStatus,
    ScanJob,
)
from backend.database.repositories import AssessmentRepository

logger = logging.getLogger("Vulnivity.api.progress")
router = APIRouter(tags=["Progress"])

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
    repo = AssessmentRepository(db)
    assessment = await repo.get_by_id(assessment_id)
    if assessment is None:
        return {"error": "Assessment not found"}

    jobs_result = await db.execute(
        select(ScanJob)
        .where(ScanJob.assessment_id == assessment_id)
        .order_by(ScanJob.created_at)
    )
    jobs = list(jobs_result.scalars().all())

    logs_result = await db.execute(
        select(ActivityLog)
        .where(ActivityLog.assessment_id == assessment_id)
        .order_by(ActivityLog.timestamp.desc())
        .limit(20)
    )
    recent_logs = list(reversed(logs_result.scalars().all()))

    completed = sum(1 for j in jobs if j.status == JobStatus.COMPLETED)
    failed    = sum(1 for j in jobs if j.status == JobStatus.FAILED)
    skipped   = sum(1 for j in jobs if j.status == JobStatus.SKIPPED)
    pending   = sum(1 for j in jobs if j.status == JobStatus.PENDING)
    running   = sum(1 for j in jobs if j.status == JobStatus.RUNNING)

    current_phase = next(
        (j.module_name.replace("_", " ").title() for j in jobs if j.status == JobStatus.RUNNING),
        None,
    )

    elapsed_seconds = None
    if assessment.started_at:
        end = assessment.completed_at or datetime.now(timezone.utc)
        start = assessment.started_at
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        elapsed_seconds = round((end - start).total_seconds(), 1)

    # Find orchestrator job id to check live asyncio task status
    orchestrator_job_id = next(
        (j.id for j in jobs if j.module_name == "orchestrator"), None
    )
    jm = get_job_manager()

    return {
        "assessment_id": assessment_id,
        "assessment_code": assessment.assessment_code,
        "name": assessment.name,
        "target_url": assessment.target_url,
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
                "status": j.status,
                "started_at": j.started_at.isoformat() if j.started_at else None,
                "completed_at": j.completed_at.isoformat() if j.completed_at else None,
                "duration_seconds": j.duration_seconds,
                "error": j.error_message,
            }
            for j in jobs
        ],
        "recent_logs": [
            {
                "event_type": log.event_type,
                "message": log.message,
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
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")
    return await _build_progress(assessment_id, db)


@router.websocket("/assessments/{assessment_id}/ws")
async def progress_websocket(assessment_id: str, websocket: WebSocket) -> None:
    """
    WebSocket stream — pushes progress JSON every 2 s while running.
    Closes automatically when the assessment reaches a terminal state.
    """
    await websocket.accept()
    logger.info("WebSocket connected for assessment %s", assessment_id)

    try:
        while True:
            async with AsyncSessionLocal() as db:
                snapshot = await _build_progress(assessment_id, db)

            await websocket.send_text(json.dumps(snapshot, default=str))

            terminal = {
                AssessmentStatus.COMPLETED,
                AssessmentStatus.FAILED,
                AssessmentStatus.CANCELED,
            }
            if snapshot.get("status") in terminal:
                await websocket.close()
                return

            await asyncio.sleep(2)

    except WebSocketDisconnect:
        logger.info("WebSocket disconnected for assessment %s", assessment_id)
    except Exception as exc:
        logger.error("WebSocket error for %s: %s", assessment_id, exc)
        try:
            await websocket.close(code=1011)
        except Exception:
            pass
