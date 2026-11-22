"""
Scan job routes — start, monitor, and cancel assessment scans.
Phase 2: hooks into the real JobManager and Orchestrator.
"""

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.job_manager import get_job_manager
from backend.core.orchestrator import AssessmentOrchestrator
from backend.database.database import get_db, AsyncSessionLocal
from backend.database.models import (
    ActivityLog,
    AssessmentStatus,
    JobStatus,
    ScanJob,
)
from backend.database.repositories import AssessmentRepository

logger = logging.getLogger("Vulnivity.api.scans")
router = APIRouter(tags=["Scans"])


@router.post("/assessments/{assessment_id}/scans", status_code=202)
async def start_scan(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Start a background scan for an assessment.
    Validates prerequisites then hands off to the JobManager + Orchestrator.
    """
    repo = AssessmentRepository(db)
    assessment = await repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    if not assessment.authorization_confirmed:
        raise HTTPException(
            status_code=403,
            detail=(
                "Scanning is blocked: authorization has not been confirmed "
                "for this assessment."
            ),
        )
    if assessment.status == AssessmentStatus.RUNNING:
        raise HTTPException(status_code=409, detail="Assessment is already running")
    if assessment.status == AssessmentStatus.COMPLETED:
        raise HTTPException(
            status_code=409,
            detail="Assessment is already completed. Create a new assessment to re-test.",
        )

    # Create the top-level orchestrator job record
    job = ScanJob(
        assessment_id=assessment_id,
        module_name="orchestrator",
        tool_name=None,
        status=JobStatus.PENDING,
        configuration_snapshot={"scan_profile": assessment.scan_profile},
    )
    db.add(job)

    log = ActivityLog(
        assessment_id=assessment_id,
        event_type="scan_queued",
        message=f"Scan queued for assessment {assessment.assessment_code}",
        severity="info",
        timestamp=datetime.now(timezone.utc),
    )
    db.add(log)
    await db.flush()

    job_id = job.id

    # Mark assessment as running before submitting to avoid race
    await repo.update(assessment_id, {"status": AssessmentStatus.RUNNING})

    # Submit the orchestrator coroutine to the background job manager
    jm = get_job_manager()
    orchestrator = AssessmentOrchestrator(
        assessment_id=assessment_id,
        db_session_factory=AsyncSessionLocal,
        orchestrator_job_id=job_id,
    )
    accepted = await jm.submit(job_id, orchestrator.run())

    if not accepted:
        # Concurrency limit hit — roll back status
        await repo.update(assessment_id, {"status": AssessmentStatus.PENDING})
        raise HTTPException(
            status_code=503,
            detail=(
                f"Maximum concurrent jobs ({jm._max_concurrent}) already running. "
                "Try again shortly."
            ),
        )

    # Update orchestrator job to running
    result = await db.execute(select(ScanJob).where(ScanJob.id == job_id))
    orchestrator_job = result.scalar_one_or_none()
    if orchestrator_job:
        orchestrator_job.status = JobStatus.RUNNING
        orchestrator_job.started_at = datetime.now(timezone.utc)
    await db.flush()

    logger.info(
        "Scan started for assessment %s (job=%s)",
        assessment.assessment_code, job_id,
    )
    return {
        "message": "Scan started",
        "assessment_id": assessment_id,
        "job_id": job_id,
        "status": "running",
    }


@router.get("/assessments/{assessment_id}/scans")
async def list_scan_jobs(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> dict:
    result = await db.execute(
        select(ScanJob)
        .where(ScanJob.assessment_id == assessment_id)
        .order_by(ScanJob.created_at.desc())
    )
    jobs = result.scalars().all()
    return {
        "assessment_id": assessment_id,
        "jobs": [
            {
                "id": j.id,
                "module_name": j.module_name,
                "tool_name": j.tool_name,
                "status": j.status,
                "started_at": j.started_at,
                "completed_at": j.completed_at,
                "duration_seconds": j.duration_seconds,
                "error_message": j.error_message,
            }
            for j in jobs
        ],
    }


@router.get("/scans/{job_id}")
async def get_scan_job(job_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    result = await db.execute(select(ScanJob).where(ScanJob.id == job_id))
    job = result.scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found")
    return {
        "id": job.id,
        "assessment_id": job.assessment_id,
        "module_name": job.module_name,
        "tool_name": job.tool_name,
        "status": job.status,
        "started_at": job.started_at,
        "completed_at": job.completed_at,
        "duration_seconds": job.duration_seconds,
        "exit_code": job.exit_code,
        "error_message": job.error_message,
        "configuration_snapshot": job.configuration_snapshot,
    }


@router.post("/scans/{job_id}/cancel")
async def cancel_scan(job_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    result = await db.execute(select(ScanJob).where(ScanJob.id == job_id))
    job = result.scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found")

    if job.status not in (JobStatus.PENDING, JobStatus.RUNNING):
        raise HTTPException(
            status_code=409,
            detail=f"Cannot cancel a job with status '{job.status}'",
        )

    # Signal the asyncio task to cancel
    jm = get_job_manager()
    jm_canceled = await jm.cancel(job_id)

    # Always update DB status regardless of whether the asyncio task was found
    # (it may have already completed between the status check and here)
    job.status = JobStatus.CANCELED
    job.completed_at = datetime.now(timezone.utc)
    if job.started_at:
        job.duration_seconds = (job.completed_at - job.started_at).total_seconds()

    repo = AssessmentRepository(db)
    await repo.update(job.assessment_id, {"status": AssessmentStatus.CANCELED})

    db.add(ActivityLog(
        assessment_id=job.assessment_id,
        job_id=job_id,
        event_type="scan_canceled",
        message="Scan canceled by user",
        severity="warning",
        timestamp=datetime.now(timezone.utc),
    ))
    await db.flush()

    logger.info("Scan job %s canceled (asyncio task found: %s)", job_id, jm_canceled)
    return {"message": "Scan canceled", "job_id": job_id}


@router.get("/scans/{job_id}/logs")
async def get_scan_logs(job_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    result = await db.execute(select(ScanJob).where(ScanJob.id == job_id))
    job = result.scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found")

    logs_result = await db.execute(
        select(ActivityLog)
        .where(ActivityLog.job_id == job_id)
        .order_by(ActivityLog.timestamp.asc())
    )
    logs = logs_result.scalars().all()
    return {
        "job_id": job_id,
        "logs": [
            {
                "id": log.id,
                "event_type": log.event_type,
                "message": log.message,
                "severity": log.severity,
                "timestamp": log.timestamp,
            }
            for log in logs
        ],
    }
