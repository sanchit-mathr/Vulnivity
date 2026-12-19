"""Finding CRUD and validation routes."""

import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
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
from backend.core.finding_normalizer import _sanitize_text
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
    await EventManager(db, finding.assessment_id).log("finding_created", f"Created {finding_code}", finding_id=finding.id)
    logger.info("Finding created: %s for assessment %s", finding_code, payload.assessment_id)
    return FindingResponse.model_validate(finding)


@router.post("/import/zap")
async def import_zap_report(request: Request, assessment_id: str, db: AsyncSession = Depends(get_db)):
    """Accept bounded JSON only. Imports create no jobs, coverage or validation decisions."""
    from backend.core.finding_normalizer import persist_findings_batch
    from backend.core.scope_manager import ScopeManager
    from backend.database.models import AssessmentStatus
    from backend.integrations.zap_adapter import ZapAdapter

    assessment = await AssessmentRepository(db).get_by_id(assessment_id)
    if assessment is None:
        raise HTTPException(404, "Assessment not found")
    if assessment.status != AssessmentStatus.PENDING:
        raise HTTPException(409, "Import requires a pending assessment")
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise HTTPException(415, "Expected a ZAP JSON report")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 2 * 1024 * 1024:
            raise HTTPException(413, "Report exceeds 2 MiB")
        body.extend(chunk)
    try:
        records = ZapAdapter.parse_manual_report(
            bytes(body), ScopeManager.from_assessment(assessment.scope_entries))
    except (ValueError, RecursionError):
        raise HTTPException(422, "Invalid, ambiguous or out-of-scope ZAP report") from None
    saved = await persist_findings_batch(db, assessment_id, records)
    await EventManager(db, assessment_id).log(
        "manual_zap_import", f"Manual ZAP report import. {saved} observations saved.",
        result_count=saved,
    )
    return {"source": "manual_import", "imported": saved, "duplicates": len(records) - saved}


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


async def _save_review(db, finding_id, data, event):
    """Store review changes and a non-sensitive history entry in the same transaction."""
    repo = FindingRepository(db)
    previous = await repo.get_by_id(finding_id)
    if previous is None:
        raise HTTPException(404, "Finding not found")
    changes = []
    for key, value in data.items():
        if key in {"validation_notes", "reviewer"} and isinstance(value, str):
            value = data[key] = _sanitize_text(value)
        before = getattr(previous, key)
        if before == value or key == "validated_at":
            continue
        label = key.replace("_", " ")
        if key in {"severity", "validation_status", "remediation_status", "retest_status"}:
            changes.append(f"{label} {before.value} → {value.value}")
        else:
            changes.append(label)
    updated = await repo.update(finding_id, data)
    if updated is None:
        raise HTTPException(404, "Finding not found")
    description = ", ".join(changes) or "review saved without a status change"
    await EventManager(db, updated.assessment_id).log(
        event, f"{updated.finding_code} — {description}", finding_id=finding_id,
    )
    return updated


@router.patch("/{finding_id}", response_model=FindingResponse)
async def update_finding(
    finding_id: str,
    payload: FindingUpdate,
    db: AsyncSession = Depends(get_db),
) -> FindingResponse:
    update_data = payload.model_dump(exclude_none=True)
    if "cvss_score" in payload.model_fields_set:
        update_data["cvss_score"] = payload.cvss_score
    if not update_data:
        raise HTTPException(status_code=400, detail="No fields to update")
    finding = await _save_review(db, finding_id, update_data, "finding_updated")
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
    existing = await repo.get_by_id(finding_id)
    if existing is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    if validation_status in {
        ValidationStatus.FALSE_POSITIVE,
        ValidationStatus.NOT_REPRODUCIBLE,
        ValidationStatus.ACCEPTED_RISK,
    }:
        effective_notes = (notes if notes is not None else existing.validation_notes) or ""
        if not effective_notes.strip():
            raise HTTPException(
                status_code=422,
                detail=f"A rationale in validation notes is required when marking a finding as {validation_status.value}.",
            )

    update_data: dict = {
        "validation_status": validation_status,
        "validated_at": datetime.now(UTC),
    }
    if notes is not None:
        update_data["validation_notes"] = notes
    if reviewer is not None:
        update_data["reviewer"] = reviewer
    finding = await _save_review(db, finding_id, update_data, "finding_validated")
    return FindingResponse.model_validate(finding)


@router.delete("/{finding_id}", response_model=MessageResponse)
async def delete_finding(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    repo = FindingRepository(db)
    item = await repo.get_by_id(finding_id)
    if item is None:
        raise HTTPException(404, "Finding not found")
    await EventManager(db, item.assessment_id).log(
        "finding_deleted", f"Removed {item.finding_code}", finding_id=item.id,
    )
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
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid retest_status: {retest_status}") from exc

    repo = FindingRepository(db)
    update_data: dict = {"retest_status": status_enum}
    if notes:
        # Append to validation notes
        existing = await repo.get_by_id(finding_id)
        if existing and existing.validation_notes:
            update_data["validation_notes"] = existing.validation_notes + f"\n\nRetest: {notes}"
        else:
            update_data["validation_notes"] = f"Retest: {notes}"

    finding = await _save_review(db, finding_id, update_data, "finding_retested")
    return FindingResponse.model_validate(finding)
