"""Assessment CRUD routes."""

import logging
import uuid
from datetime import UTC, datetime
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.schemas import (
    AssessmentCreate,
    AssessmentListResponse,
    AssessmentResponse,
    AssessmentStats,
    AssessmentUpdate,
    MessageResponse,
)
from backend.core.event_manager import EventManager
from backend.core.scope_manager import ScopeManager
from backend.core.settings_service import get_effective_settings
from backend.database.database import get_db
from backend.database.models import ActivityLog, Assessment, AssessmentStatus, ScopeEntry
from backend.database.repositories import AssessmentRepository

logger = logging.getLogger("Vulnivity.api.assessments")
router = APIRouter(prefix="/assessments", tags=["Assessments"])


def _generate_code() -> str:
    year = datetime.now(UTC).year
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

    assessment_data = payload.model_dump(exclude={"scope_entries"})
    if "scan_profile" not in payload.model_fields_set:
        defaults = await get_effective_settings(db)
        assessment_data["scan_profile"] = defaults["default_scan_profile"]

    entries = [entry.model_dump() for entry in payload.scope_entries]
    host = urlsplit(payload.target_url).hostname
    if not any(e["is_allowed"] and e["scope_type"] == "hostname" and e["scope_value"] == host
               for e in entries):
        entries.insert(0, dict(scope_type="hostname", scope_value=host, is_allowed=True,
                               description="Primary target (exact host)"))
    if not ScopeManager(entries).is_in_scope(payload.target_url):
        raise HTTPException(422, "Primary target is excluded or outside the permitted paths")
    keys = {(e["scope_type"], e["scope_value"], e["is_allowed"]) for e in entries}
    if len(keys) != len(entries):
        raise HTTPException(422, "Duplicate scope entries")

    assessment_data["assessment_code"] = _generate_code()
    assessment = await repo.create(assessment_data)
    db.add_all(ScopeEntry(assessment_id=assessment.id, **entry) for entry in entries)
    await db.flush()

    await EventManager(db, assessment.id).log("assessment_created", "Assessment created")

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
    current = await repo.get_by_id(assessment_id)
    if current is None:
        raise HTTPException(404, "Assessment not found")
    if current.status != AssessmentStatus.PENDING:
        raise HTTPException(409, "Only pending assessments can be edited")
    if update_data.get("authorization_confirmed") and not ScopeManager.from_assessment(
        current.scope_entries
    ).is_in_scope(current.target_url):
        raise HTTPException(422, "Primary target must be within scope")
    if "scan_profile" in update_data and update_data["scan_profile"] != current.scan_profile:
        update_data.setdefault("authorization_confirmed", False)
    assessment = await repo.update(assessment_id, update_data)
    await EventManager(db, assessment_id).log("assessment_updated", "Assessment details updated")
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return AssessmentResponse.model_validate(assessment)


@router.post("/{assessment_id}/follow-up", response_model=AssessmentResponse, status_code=status.HTTP_201_CREATED)
async def create_follow_up_assessment(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> AssessmentResponse:
    """
    Create a new PENDING assessment seeded with the source assessment's target,
    profile, and current scope entries (including explicitly promoted candidates).

    Preserves the source assessment's immutable scope_snapshot and forces
    authorization_confirmed=False so the operator reviews before launching.
    """
    repo = AssessmentRepository(db)
    source = await repo.get_by_id(assessment_id)
    if source is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    follow_up_data = {
        "assessment_code": _generate_code(),
        "name": f"{source.name[:235]} (Follow-Up)",
        "organization": source.organization,
        "description": (
            f"Follow-up assessment seeded from {source.assessment_code}."
            + (f" {source.description}" if source.description else "")
        ),
        "target_url": source.target_url,
        "environment": source.environment,
        "scan_profile": source.scan_profile,
        "authorization_confirmed": False,
        "owasp_standards": list(source.owasp_standards or ["OWASP Top 10:2025"]),
    }
    created = await repo.create(follow_up_data)
    for entry in source.scope_entries:
        db.add(
            ScopeEntry(
                assessment_id=created.id,
                scope_type=entry.scope_type,
                scope_value=entry.scope_value,
                is_allowed=entry.is_allowed,
                description=entry.description,
            )
        )
    await db.flush()
    await EventManager(db, created.id).log(
        "assessment_created",
        f"Follow-up assessment seeded from {source.assessment_code} — review scope and confirm authorization",
    )
    loaded = await repo.get_by_id(created.id)
    if loaded is None:
        raise HTTPException(status_code=500, detail="Follow-up assessment creation failed")
    return AssessmentResponse.model_validate(loaded)


@router.post("/{assessment_id}/reschedule", response_model=AssessmentResponse)
async def reschedule_assessment(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> AssessmentResponse:
    if await AssessmentRepository(db).get_by_id(assessment_id) is None:
        raise HTTPException(404, "Assessment not found")
    raise HTTPException(409, "Rescheduling would erase history. Create a new assessment.")


@router.delete("/{assessment_id}", response_model=MessageResponse)
async def delete_assessment(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    repo = AssessmentRepository(db)
    assessment = await repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    if assessment.status != AssessmentStatus.PENDING:
        raise HTTPException(409, "Only unused pending assessments may be deleted")
    has_history = await db.scalar(select(Assessment.id).where(
        Assessment.id == assessment_id,
        Assessment.scan_jobs.any() | Assessment.findings.any() | Assessment.reports.any()
        | Assessment.activity_logs.any(ActivityLog.event_type.notin_([
            "assessment_created", "assessment_updated", "scope_added", "scope_updated", "scope_removed"
        ])) | Assessment.assets.any() | Assessment.endpoints.any()
        | Assessment.technologies.any() | Assessment.coverage_entries.any(),
    ))
    if has_history:
        raise HTTPException(409, "Assessment has history. Deletion would discard records.")
    deleted = await repo.delete(assessment_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Assessment not found")
    logger.info("Assessment deleted: %s", assessment_id)
    return MessageResponse(message="Assessment deleted successfully")
