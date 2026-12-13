"""Finding CRUD and validation routes."""

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.schemas import (
    FindingCreate,
    FindingListResponse,
    FindingResponse,
    FindingUpdate,
    MessageResponse,
    SeverityStats,
)
from backend.core.event_manager import EventManager
from backend.database.database import get_db
from backend.database.models import Severity, ValidationStatus
from backend.database.repositories import AssessmentRepository, FindingRepository

logger = logging.getLogger("Vulnivity.api.findings")
router = APIRouter(prefix="/findings", tags=["Findings"])


@router.get("", response_model=FindingListResponse)
async def list_findings(
    assessment_id: str | None = Query(default=None),
    severity: Severity | None = Query(default=None),
    validation_status: ValidationStatus | None = Query(default=None),
    search: str | None = Query(default=None, max_length=512),
    category: str | None = Query(default=None, max_length=512),
    source: str | None = Query(default=None, max_length=512),
    asset: str | None = Query(default=None, max_length=512),
    endpoint: str | None = Query(default=None, max_length=512),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
) -> FindingListResponse:
    repo = FindingRepository(db)
    items, total = await repo.review_page(
        search=search,
        category=category,
        source=source,
        asset=asset,
        endpoint=endpoint,
        assessment_id=assessment_id,
        severity=severity,
        validation_status=validation_status,
        skip=skip,
        limit=limit,
    )
    return FindingListResponse(
        items=[FindingResponse.model_validate(f) for f in items],
        total=total,
        skip=skip,
        limit=limit,
    )


@router.post("", response_model=FindingResponse, status_code=status.HTTP_201_CREATED)
async def create_finding(
    payload: FindingCreate,
    db: AsyncSession = Depends(get_db),
) -> FindingResponse:
    repo = FindingRepository(db)
    if await AssessmentRepository(db).get_by_id(payload.assessment_id) is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    finding_code = await repo.next_finding_code(payload.assessment_id)
    data = payload.model_dump()
    data["finding_code"] = finding_code
    finding = await repo.create(data)
    await EventManager(db, finding.assessment_id).log("finding_created", f"Created {finding_code}")
    logger.info("Finding created: %s for assessment %s", finding_code, payload.assessment_id)
    return FindingResponse.model_validate(finding)


@router.get("/severity-stats", response_model=SeverityStats)
async def get_severity_stats(
    assessment_id: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
) -> SeverityStats:
    repo = FindingRepository(db)
    stats = await repo.get_severity_stats(assessment_id=assessment_id)
    return SeverityStats(**stats)


@router.get("/{finding_id}", response_model=FindingResponse)
async def get_finding(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
) -> FindingResponse:
    repo = FindingRepository(db)
    finding = await repo.get_by_id(finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return FindingResponse.model_validate(finding)


@router.patch("/{finding_id}", response_model=FindingResponse)
async def update_finding(
    finding_id: str,
    payload: FindingUpdate,
    db: AsyncSession = Depends(get_db),
) -> FindingResponse:
    repo = FindingRepository(db)
    update_data = payload.model_dump(exclude_none=True)
    if "cvss_score" in payload.model_fields_set:
        update_data["cvss_score"] = payload.cvss_score
    if not update_data:
        raise HTTPException(status_code=400, detail="No fields to update")
    finding = await repo.update(finding_id, update_data)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    await EventManager(db, finding.assessment_id).log("finding_updated", f"Updated {finding.finding_code}")
    return FindingResponse.model_validate(finding)


@router.post("/{finding_id}/validate", response_model=FindingResponse)
async def validate_finding(
    finding_id: str,
    validation_status: ValidationStatus,
    notes: str | None = None,
    reviewer: str | None = None,
    db: AsyncSession = Depends(get_db),
) -> FindingResponse:
    repo = FindingRepository(db)
    update_data: dict = {
        "validation_status": validation_status,
        "validated_at": datetime.now(timezone.utc),
    }
    if notes is not None:
        update_data["validation_notes"] = notes
    if reviewer is not None:
        update_data["reviewer"] = reviewer
    finding = await repo.update(finding_id, update_data)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    await EventManager(db, finding.assessment_id).log(
        "finding_validated", f"{finding.finding_code} validation changed to {validation_status.value}"
    )
    logger.info("Finding %s validated as %s", finding_id, validation_status)
    return FindingResponse.model_validate(finding)


@router.delete("/{finding_id}", response_model=MessageResponse)
async def delete_finding(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    repo = FindingRepository(db)
    deleted = await repo.delete(finding_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Finding not found")
    return MessageResponse(message="Finding deleted successfully")


@router.post("/{finding_id}/retest", response_model=FindingResponse)
async def retest_finding(
    finding_id: str,
    retest_status: str,
    notes: str | None = None,
    db: AsyncSession = Depends(get_db),
) -> FindingResponse:
    """Record a retest result for a finding."""
    from backend.database.models import RetestStatus
    try:
        status_enum = RetestStatus(retest_status)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"Invalid retest_status: {retest_status}")

    repo = FindingRepository(db)
    update_data: dict = {"retest_status": status_enum}
    if notes:
        # Append to validation notes
        existing = await repo.get_by_id(finding_id)
        if existing and existing.validation_notes:
            update_data["validation_notes"] = existing.validation_notes + f"\n\nRetest: {notes}"
        else:
            update_data["validation_notes"] = f"Retest: {notes}"

    finding = await repo.update(finding_id, update_data)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    logger.info("Finding %s retest status set to %s", finding_id, retest_status)
    return FindingResponse.model_validate(finding)
