"""
Scan job routes — start, monitor, and cancel assessment scans.
Phase 2: hooks into the real JobManager and Orchestrator.
"""

import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.event_manager import (
    EventManager,
    job_error_code,
    public_message,
    public_operations,
)
from backend.core.job_manager import get_job_manager
from backend.core.orchestrator import AssessmentOrchestrator
from backend.core.scope_manager import ScopeManager
from backend.core.settings_service import get_effective_settings
from backend.database.database import AsyncSessionLocal, get_db
from backend.database.models import (
    ActivityLog,
    Assessment,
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
    if assessment.status != AssessmentStatus.PENDING:
        raise HTTPException(409, "Only pending assessments may be started")
    if not ScopeManager.from_assessment(assessment.scope_entries).is_in_scope(assessment.target_url):
        raise HTTPException(403, "Primary target is outside authorized scope")

    # Create the top-level orchestrator job record
    job = ScanJob(
        assessment_id=assessment_id,
        module_name="orchestrator",
        tool_name=None,
        status=JobStatus.PENDING,
        configuration_snapshot={"scan_profile": assessment.scan_profile},
    )
    db.add(job)

    await db.flush()
    job_id = job.id
    await EventManager(db, assessment_id, job_id).log("scan_queued", "Assessment queued")

    # A second request must never claim the same pending assessment.
    claim = await db.execute(update(Assessment).where(
        Assessment.id == assessment_id,
        Assessment.status == AssessmentStatus.PENDING,
        Assessment.authorization_confirmed.is_(True),
        Assessment.updated_at == assessment.updated_at,
    ).values(status=AssessmentStatus.RUNNING))
    if claim.rowcount != 1:
        raise HTTPException(409, "Assessment changed. Refresh and review before starting.")

    # Submit the orchestrator coroutine to the background job manager
    jm = get_job_manager()
    if getattr(jm, "_explicit_max_concurrent", False):
        effective_concurrency = jm._max_concurrent
    else:
        effective_settings = await get_effective_settings(db)
        effective_concurrency = int(effective_settings.get("max_concurrent_jobs", jm._max_concurrent))
    orchestrator = AssessmentOrchestrator(
        assessment_id=assessment_id,
        db_session_factory=AsyncSessionLocal,
        orchestrator_job_id=job_id,
    )
    # The worker uses a separate session. Make the claim and job visible first.
    job.status = JobStatus.RUNNING
    job.started_at = datetime.now(UTC)
    await db.commit()
    worker = orchestrator.run()
    try:
        accepted = await jm.submit(job_id, worker, max_concurrent=effective_concurrency)
    except Exception:
        worker.close()
        job.status = JobStatus.FAILED
        job.completed_at = datetime.now(UTC)
        job.configuration_snapshot = {**(job.configuration_snapshot or {}), "error_code": "JOB-SUBMIT"}
        job.error_message = "Job submission failed"
        assessment.status = AssessmentStatus.FAILED
        assessment.completed_at = job.completed_at
        await db.commit()
        raise

    if not accepted:
        worker.close()
        job.status = JobStatus.FAILED
        job.completed_at = datetime.now(UTC)
        job.configuration_snapshot = {**(job.configuration_snapshot or {}), "error_code": "JOB-CAPACITY"}
        job.error_message = "Submission rejected by concurrency limit"
        await repo.update(assessment_id, {"status": AssessmentStatus.PENDING})
        await db.commit()
        raise HTTPException(
            status_code=503,
            detail=(
                f"Maximum concurrent jobs ({effective_concurrency}) already running. "
                "Try again shortly."
            ),
        )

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
                "exit_code": j.exit_code,
                "error_code": job_error_code(j),
                "operations": public_operations(j),
                "error_message": public_message(j.error_message) if j.error_message else None,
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
        "error_code": job_error_code(job),
        "operations": public_operations(job),
        "error_message": public_message(job.error_message) if job.error_message else None,
        "configuration_snapshot": {
            key: value for key, value in (job.configuration_snapshot or {}).items()
            if key in {"scan_profile", "max_scan_duration", "rate_limit"}
            and isinstance(value, int | float | str)
        },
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

    assessment = await AssessmentRepository(db).get_by_id(job.assessment_id)
    if not assessment or assessment.status != AssessmentStatus.RUNNING or job.module_name != "orchestrator":
        raise HTTPException(409, "Only a running assessment's coordinating job can be canceled")
    jm = get_job_manager()
    if not await jm.cancel(job_id):
        raise HTTPException(409, "No live task found. Refresh to check the persisted status.")
    requested_at = datetime.now(UTC)
    await jm.wait_for(job_id, timeout=5)
    if jm.is_running(job_id):
        raise HTTPException(409, "Cancellation requested but task termination is unconfirmed")
    await db.refresh(job)
    await db.refresh(assessment, ["status"])
    if (job.status not in (JobStatus.PENDING, JobStatus.RUNNING, JobStatus.CANCELED)
            or assessment.status not in (AssessmentStatus.RUNNING, AssessmentStatus.CANCELED)):
        raise HTTPException(409, "Execution already ended. Refresh to see the result.")
    now = datetime.now(UTC)
    job.status = JobStatus.CANCELED
    job.configuration_snapshot = {**(job.configuration_snapshot or {}), "error_code": "JOB-CANCELED"}
    job.error_message = "Canceled by user"
    job.completed_at = now
    if job.started_at:
        start = job.started_at
        if start.tzinfo is None:
            start = start.replace(tzinfo=UTC)
        job.duration_seconds = (now - start).total_seconds()
    assessment.status = AssessmentStatus.CANCELED
    assessment.completed_at = now

    db.add(ActivityLog(
        assessment_id=job.assessment_id, job_id=job_id, timestamp=requested_at,
        event_type="cancel_requested", severity="warning", message="Cancellation requested",
    ))
    db.add(ActivityLog(
        assessment_id=job.assessment_id,
        job_id=job_id,
        event_type="scan_canceled",
        message="Scan canceled by user",
        severity="warning",
        timestamp=datetime.now(UTC),
    ))
    await db.flush()

    logger.info("Scan job %s canceled", job_id)
    return {"message": "Scan canceled", "job_id": job_id, "status": job.status}


@router.get("/scans/{job_id}/logs")
async def get_scan_logs(
    job_id: str, db: AsyncSession = Depends(get_db),
    skip: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=200),
) -> dict:
    result = await db.execute(select(ScanJob).where(ScanJob.id == job_id))
    job = result.scalar_one_or_none()
    if job is None:
        raise HTTPException(status_code=404, detail="Scan job not found")

    logs_result = await db.execute(
        select(ActivityLog)
        .where(ActivityLog.job_id == job_id)
        .order_by(ActivityLog.timestamp.asc(), ActivityLog.id.asc()).offset(skip).limit(limit)
    )
    logs = logs_result.scalars().all()
    return {
        "job_id": job_id,
        "logs": [
            {
                "id": log.id,
                "event_type": log.event_type,
                "message": public_message(log.message),
                "severity": log.severity,
                "timestamp": log.timestamp,
            }
            for log in logs
        ],
    }
