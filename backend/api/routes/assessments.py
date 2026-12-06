"""Assessment CRUD routes."""

import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.schemas import (
    AssessmentCreate,
    AssessmentListResponse,
    AssessmentResponse,
    AssessmentStats,
    AssessmentUpdate,
    MessageResponse,
)
from backend.database.database import get_db
from backend.database.models import AssessmentStatus, ScopeEntry
from backend.database.repositories import AssessmentRepository

logger = logging.getLogger("Vulnivity.api.assessments")
router = APIRouter(prefix="/assessments", tags=["Assessments"])


def _generate_code() -> str:
    year = datetime.now(timezone.utc).year
    short = uuid.uuid4().hex[:6].upper()
    return f"VAPT-{year}-{short}"


@router.get("", response_model=AssessmentListResponse)
async def list_assessments(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
    status: AssessmentStatus | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
) -> AssessmentListResponse:
    repo = AssessmentRepository(db)
    items = await repo.get_all(skip=skip, limit=limit, status=status)
    total = await repo.count(status=status)
    return AssessmentListResponse(
        items=[AssessmentResponse.model_validate(a) for a in items],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.post("", response_model=AssessmentResponse, status_code=status.HTTP_201_CREATED)
async def create_assessment(
    payload: AssessmentCreate,
    db: AsyncSession = Depends(get_db),
) -> AssessmentResponse:
    repo = AssessmentRepository(db)

    # Build the assessment record
    assessment_data = payload.model_dump(exclude={"scope_entries"})
    assessment_data["assessment_code"] = _generate_code()
    assessment = await repo.create(assessment_data)

    # Persist scope entries
    for entry in payload.scope_entries:
        scope = ScopeEntry(
            assessment_id=assessment.id,
            **entry.model_dump(),
        )
        db.add(scope)

    # If no scope entries provided, add the target domain automatically
    if not payload.scope_entries:
        from urllib.parse import urlparse
        parsed = urlparse(payload.target_url)
        hostname = parsed.hostname or ""
        if hostname:
            scope = ScopeEntry(
                assessment_id=assessment.id,
                scope_type="domain",
                scope_value=hostname,
                is_allowed=True,
                description="Primary target — added automatically from target URL",
            )
            db.add(scope)

    await db.flush()

    # Re-fetch with relationships loaded to avoid lazy-loading in async context
    created = await repo.get_by_id(assessment.id)
    if created is None:
        raise HTTPException(status_code=500, detail="Assessment creation failed")

    logger.info("Assessment created: %s (%s)", created.assessment_code, created.name)
    return AssessmentResponse.model_validate(created)


@router.get("/stats", response_model=AssessmentStats)
async def get_assessment_stats(db: AsyncSession = Depends(get_db)) -> AssessmentStats:
    repo = AssessmentRepository(db)
    stats = await repo.get_stats()
    return AssessmentStats(**stats)


@router.get("/{assessment_id}", response_model=AssessmentResponse)
async def get_assessment(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> AssessmentResponse:
    repo = AssessmentRepository(db)
    assessment = await repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return AssessmentResponse.model_validate(assessment)


@router.patch("/{assessment_id}", response_model=AssessmentResponse)
async def update_assessment(
    assessment_id: str,
    payload: AssessmentUpdate,
    db: AsyncSession = Depends(get_db),
) -> AssessmentResponse:
    repo = AssessmentRepository(db)
    update_data = payload.model_dump(exclude_none=True)
    if not update_data:
        raise HTTPException(status_code=400, detail="No fields to update")
    assessment = await repo.update(assessment_id, update_data)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return AssessmentResponse.model_validate(assessment)


@router.post("/{assessment_id}/reschedule", response_model=AssessmentResponse)
async def reschedule_assessment(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> AssessmentResponse:
    """Reset a completed or failed assessment so it can be re-scanned from scratch."""
    from sqlalchemy import delete as _delete
    from backend.database.models import Finding, ScanJob

    repo = AssessmentRepository(db)
    assessment = await repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    # Block reschedule while a scan is actively running (Blocker 3)
    if assessment.status == AssessmentStatus.RUNNING:
        raise HTTPException(
            status_code=409,
            detail="Cannot reschedule an assessment while it is running. Cancel it first.",
        )

    # Delete only scanner-generated findings; preserve manually created ones (Blocker 2)
    await db.execute(
        _delete(Finding).where(
            Finding.assessment_id == assessment_id,
            Finding.discovered_by != "manual",
        )
    )

    # Delete existing scan jobs for this assessment
    await db.execute(_delete(ScanJob).where(ScanJob.assessment_id == assessment_id))

    # Reset assessment state
    updated = await repo.update(
        assessment_id,
        {
            "status": AssessmentStatus.PENDING,
            "started_at": None,
            "completed_at": None,
            "scope_snapshot": None,
            "configuration_snapshot": None,
        },
    )
    if updated is None:
        raise HTTPException(status_code=500, detail="Failed to reset assessment state")

    logger.info("Assessment rescheduled: %s", assessment_id)
    return AssessmentResponse.model_validate(updated)


@router.delete("/{assessment_id}", response_model=MessageResponse)
async def delete_assessment(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    repo = AssessmentRepository(db)
    assessment = await repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    if assessment.status == AssessmentStatus.RUNNING:
        raise HTTPException(
            status_code=409,
            detail="Cannot delete an assessment while it is running. Cancel it first.",
        )
    deleted = await repo.delete(assessment_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Assessment not found")
    logger.info("Assessment deleted: %s", assessment_id)
    return MessageResponse(message="Assessment deleted successfully")
