"""
Stale job recovery.

On application startup, any assessment/job that was left in RUNNING state
(due to a crash or unclean shutdown) is marked as FAILED with a clear message.
This prevents the UI from showing permanently "running" assessments and allows
the user to restart the scan.
"""

import logging
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import (
    ActivityLog,
    AssessmentStatus,
    EventSeverity,
    JobStatus,
    ScanJob,
    Assessment,
)

logger = logging.getLogger("Vulnivity.core.recovery")


async def recover_stale_jobs(db: AsyncSession) -> int:
    """
    Find all jobs/assessments stuck in RUNNING state and mark them FAILED.
    Returns the count of recovered records.
    """
    recovered = 0

    # --- Stale scan jobs ---
    stale_jobs_result = await db.execute(
        select(ScanJob).where(ScanJob.status == JobStatus.RUNNING)
    )
    stale_jobs = stale_jobs_result.scalars().all()

    for job in stale_jobs:
        job.status = JobStatus.FAILED
        job.completed_at = datetime.now(timezone.utc)
        job.configuration_snapshot = {**(job.configuration_snapshot or {}), "error_code": "JOB-INTERRUPTED"}
        job.error_message = (
            "Job was interrupted by an unclean application shutdown and could not complete."
        )
        if job.started_at:
            # Handle databases written by older code that stored naive datetimes
            started = job.started_at
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            job.duration_seconds = (job.completed_at - started).total_seconds()

        # Log the recovery event
        db.add(ActivityLog(
            assessment_id=job.assessment_id,
            job_id=job.id,
            event_type="job_recovered",
            message=f"Stale job '{job.module_name}' recovered after restart",
            severity=EventSeverity.WARNING,
            timestamp=datetime.now(timezone.utc),
        ))
        recovered += 1
        logger.warning(
            "Recovered stale job %s (module=%s, assessment=%s)",
            job.id, job.module_name, job.assessment_id,
        )

    # --- Stale assessments ---
    stale_assessments_result = await db.execute(
        select(Assessment).where(Assessment.status == AssessmentStatus.RUNNING)
    )
    stale_assessments = stale_assessments_result.scalars().all()

    for assessment in stale_assessments:
        assessment.status = AssessmentStatus.FAILED
        assessment.completed_at = datetime.now(timezone.utc)

        db.add(ActivityLog(
            assessment_id=assessment.id,
            job_id=None,
            event_type="assessment_recovered",
            message=(
                "Assessment was interrupted by an unclean application shutdown. "
                "Create a new scan to retry."
            ),
            severity=EventSeverity.WARNING,
            timestamp=datetime.now(timezone.utc),
        ))
        recovered += 1
        logger.warning(
            "Recovered stale assessment %s (%s)",
            assessment.id, assessment.name,
        )

    if recovered:
        await db.commit()
        logger.info("Recovery complete: %d stale records resolved", recovered)
    else:
        logger.debug("No stale jobs to recover")

    return recovered
