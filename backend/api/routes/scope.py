"""
Scope management and validation routes.
Every scan must pass scope validation before any tool executes.
"""

import logging
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.scope_manager import ScopeManager
from backend.core.target_validator import TargetValidator
from backend.database.database import get_db
from backend.database.models import ScopeEntry, ScopeType
from backend.database.repositories import AssessmentRepository

logger = logging.getLogger("Vulnivity.api.scope")
router = APIRouter(tags=["Scope"])

_validator = TargetValidator()


class ScopeEntryCreateRequest(BaseModel):
    scope_type: ScopeType
    scope_value: str
    is_allowed: bool = True
    description: str | None = None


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
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")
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
    logger.info("Scope entry added to %s: %s %s", assessment_id, payload.scope_type, payload.scope_value)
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
    entry.scope_type = payload.scope_type
    entry.scope_value = payload.scope_value.strip()
    entry.is_allowed = payload.is_allowed
    entry.description = payload.description
    await db.flush()
    await db.refresh(entry)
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
    await db.delete(entry)
    await db.flush()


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
        "Scope validation: assessment=%s url=%s valid=%s in_scope=%s",
        assessment_id, payload.url, val.valid, in_scope,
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
