"""
Scope management and validation routes.
Every scan must pass scope validation before any tool executes.
"""

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.scope_manager import ScopeManager
from backend.core.event_manager import EventManager
from backend.core.target_validator import TargetValidator
from backend.database.database import get_db
from backend.database.models import ScopeEntry, AssessmentStatus
from backend.api.schemas.assessment_schemas import ScopeEntryCreate as ScopeEntryCreateRequest
from backend.database.repositories import AssessmentRepository

logger = logging.getLogger("Vulnivity.api.scope")
router = APIRouter(tags=["Scope"])

_validator = TargetValidator()


async def _editable(db: AsyncSession, assessment_id: str):
    assessment = await AssessmentRepository(db).get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(404, "Assessment not found")
    if assessment.status != AssessmentStatus.PENDING:
        raise HTTPException(409, "Scope is locked after execution begins")
    return assessment


def _review_change(assessment, removed_id=None, replacement=None):
    entries = [e for e in assessment.scope_entries if e.id != removed_id]
    if replacement:
        if any((e.scope_type, e.scope_value, e.is_allowed) ==
               (replacement.scope_type, replacement.scope_value, replacement.is_allowed)
               for e in entries):
            raise HTTPException(409, "Scope entry already exists")
        entries.append(replacement)
    if not ScopeManager.from_assessment(entries).is_in_scope(assessment.target_url):
        raise HTTPException(422, "Scope must include the primary target")
    assessment.authorization_confirmed = False
    assessment.updated_at = datetime.now(timezone.utc)


class ScopeEntryResponse(BaseModel):
    id: str
    assessment_id: str
    scope_type: str
    scope_value: str
    is_allowed: bool
    description: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class ScopeValidationRequest(BaseModel):
    url: str


class ScopeValidationResponse(BaseModel):
    url: str
    valid: bool
    in_scope: bool
    hostname: str
    resolved_ip: str
    is_private: bool
    errors: list[str]
    warnings: list[str]


@router.get("/assessments/{assessment_id}/scope", response_model=list[ScopeEntryResponse])
async def list_scope(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> list[ScopeEntryResponse]:
    result = await db.execute(
        select(ScopeEntry)
        .where(ScopeEntry.assessment_id == assessment_id)
        .order_by(ScopeEntry.created_at)
    )
    return [ScopeEntryResponse.model_validate(e) for e in result.scalars().all()]


@router.post(
    "/assessments/{assessment_id}/scope",
    response_model=ScopeEntryResponse,
    status_code=status.HTTP_201_CREATED,
)
async def add_scope_entry(
    assessment_id: str,
    payload: ScopeEntryCreateRequest,
    db: AsyncSession = Depends(get_db),
) -> ScopeEntryResponse:
    assessment = await _editable(db, assessment_id)
    _review_change(assessment, replacement=payload)
    entry = ScopeEntry(
        assessment_id=assessment_id,
        scope_type=payload.scope_type,
        scope_value=payload.scope_value.strip(),
        is_allowed=payload.is_allowed,
        description=payload.description,
    )
    db.add(entry)
    await db.flush()
    await db.refresh(entry)
    await EventManager(db, assessment_id).log("scope_added", "Scope entry added. Review authorization.")
    logger.info("Scope entry added to %s: %s", assessment_id, payload.scope_type)
    return ScopeEntryResponse.model_validate(entry)


@router.patch("/assessments/{assessment_id}/scope/{scope_id}", response_model=ScopeEntryResponse)
async def update_scope_entry(
    assessment_id: str,
    scope_id: str,
    payload: ScopeEntryCreateRequest,
    db: AsyncSession = Depends(get_db),
) -> ScopeEntryResponse:
    result = await db.execute(
        select(ScopeEntry).where(
            ScopeEntry.id == scope_id,
            ScopeEntry.assessment_id == assessment_id,
        )
    )
    entry = result.scalar_one_or_none()
    if entry is None:
        raise HTTPException(status_code=404, detail="Scope entry not found")
    _review_change(await _editable(db, assessment_id), scope_id, payload)
    entry.scope_type = payload.scope_type
    entry.scope_value = payload.scope_value.strip()
    entry.is_allowed = payload.is_allowed
    entry.description = payload.description
    await db.flush()
    await db.refresh(entry)
    await EventManager(db, assessment_id).log("scope_updated", "Scope entry changed. Review authorization.")
    return ScopeEntryResponse.model_validate(entry)


@router.delete("/assessments/{assessment_id}/scope/{scope_id}", status_code=204)
async def delete_scope_entry(
    assessment_id: str,
    scope_id: str,
    db: AsyncSession = Depends(get_db),
) -> None:
    result = await db.execute(
        select(ScopeEntry).where(
            ScopeEntry.id == scope_id,
            ScopeEntry.assessment_id == assessment_id,
        )
    )
    entry = result.scalar_one_or_none()
    if entry is None:
        raise HTTPException(status_code=404, detail="Scope entry not found")
    _review_change(await _editable(db, assessment_id), scope_id)
    await db.delete(entry)
    await EventManager(db, assessment_id).log("scope_removed", "Scope entry removed. Review authorization.")


@router.post(
    "/assessments/{assessment_id}/scope/validate",
    response_model=ScopeValidationResponse,
)
async def validate_scope(
    assessment_id: str,
    payload: ScopeValidationRequest,
    db: AsyncSession = Depends(get_db),
) -> ScopeValidationResponse:
    """
    Validate a URL against the assessment's authorized scope.
    Runs structural/DNS validation then scope membership check.
    Called by the UI before scan start and by the orchestrator before every tool execution.
    """
    repo = AssessmentRepository(db)
    assessment = await repo.get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    val = _validator.validate(payload.url)

    in_scope = False
    if val.valid and assessment.scope_entries:
        scope_mgr = ScopeManager.from_assessment(assessment.scope_entries)
        in_scope = scope_mgr.is_in_scope(payload.url)
        if not in_scope:
            val.errors.append(
                f"'{val.hostname}' is not within the authorized scope for this assessment."
            )
    elif val.valid:
        val.errors.append("No scope entries defined. Add at least one allowed domain or host.")

    logger.info(
        "Scope validation: assessment=%s valid=%s in_scope=%s",
        assessment_id, val.valid, in_scope,
    )
    return ScopeValidationResponse(
        url=payload.url,
        valid=val.valid,
        in_scope=in_scope,
        hostname=val.hostname,
        resolved_ip=val.resolved_ip,
        is_private=val.is_private,
        errors=val.errors,
        warnings=val.warnings,
    )
