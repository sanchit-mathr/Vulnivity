"""
Evidence management routes.

POST /findings/{id}/evidence        — upload a file or add a text note
GET  /findings/{id}/evidence        — list evidence for a finding
GET  /evidence/{id}                 — get evidence metadata
GET  /evidence/{id}/download        — download evidence file
DELETE /evidence/{id}               — delete evidence item
"""

import hashlib
import logging
from pathlib import PureWindowsPath
from urllib.parse import quote
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from fastapi.responses import Response
from pydantic import BaseModel, field_serializer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.event_manager import EventManager
from backend.core.finding_normalizer import _sanitize_text
from backend.core.evidence_manager import (
    _MAX_FILE_SIZE,
    delete_evidence_file,
    get_evidence_content,
    save_evidence_file,
    save_text_evidence,
)
from backend.database.database import get_db
from backend.database.models import Assessment, Evidence, EvidenceType, Finding

logger = logging.getLogger("Vulnivity.api.evidence")
router = APIRouter(tags=["Evidence"])


class EvidenceResponse(BaseModel):
    id: str
    finding_id: str
    assessment_id: str
    evidence_type: str
    source: str | None
    file_path: str | None
    file_hash: str | None
    description: str | None
    content: str | None
    sanitized: bool
    created_at: datetime
    model_config = {"from_attributes": True}

    @field_serializer("content", "description")
    def safe_text(self, value: str | None) -> str | None:
        return _sanitize_text(value) if value else value



@router.get("/findings/{finding_id}/evidence", response_model=list[EvidenceResponse])
async def list_evidence(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
) -> list[EvidenceResponse]:
    # Verify the finding exists
    finding_result = await db.execute(select(Finding).where(Finding.id == finding_id))
    if finding_result.scalar_one_or_none() is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    result = await db.execute(
        select(Evidence).where(Evidence.finding_id == finding_id).order_by(Evidence.created_at)
    )
    items = result.scalars().all()
    return [EvidenceResponse.model_validate(e) for e in items]


@router.post(
    "/findings/{finding_id}/evidence",
    response_model=EvidenceResponse,
    status_code=status.HTTP_201_CREATED,
)
async def add_evidence(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
    evidence_type: str = Form(default="manual_note"),
    description: str = Form(default=""),
    content: str | None = Form(default=None),
    file: UploadFile | None = File(default=None),
) -> EvidenceResponse:
    """Add evidence to a finding — either a file upload or a text note."""
    # Verify finding exists
    finding_result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = finding_result.scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    # Get assessment code for the directory path
    assessment_result = await db.execute(
        select(Assessment.assessment_code).where(Assessment.id == finding.assessment_id)
    )
    assessment_code = assessment_result.scalar_one_or_none()
    if not assessment_code:
        raise HTTPException(status_code=404, detail="Assessment not found")

    file_path: str | None = None
    file_hash: str | None = None
    if file is not None and content:
        raise HTTPException(422, "Submit one file or one note")
    description = _sanitize_text(description)
    stored_content = None

    if file is not None:
        raw = await file.read(_MAX_FILE_SIZE + 1)
        if not raw:
            raise HTTPException(status_code=400, detail="Empty evidence file")
        try:
            meta = save_evidence_file(
                assessment_code=assessment_code,
                finding_id=finding_id,
                filename=file.filename or "upload",
                data=raw,
                evidence_type=evidence_type,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        file_path = meta["file_path"]
        file_hash = meta["file_hash"]
        stored_content = None  # Don't duplicate file content in DB
    elif content and content.strip():
        content = _sanitize_text(content)
        stored_content = content
        file_hash = hashlib.sha256(content.encode()).hexdigest()
        # Text-only evidence (HTTP captures, notes)
        # For short text, store inline in the content column
        # For longer text, save as a file too
        if len(content) > 5000:
            meta = save_text_evidence(assessment_code, finding_id, content, label=description[:30] or "note")
            file_path = meta["file_path"]
            file_hash = meta["file_hash"]
    else:
        raise HTTPException(status_code=400, detail="Provide either a file or content")

    try:
        ev_type_enum = EvidenceType(evidence_type)
    except ValueError:
        ev_type_enum = EvidenceType.MANUAL_NOTE

    evidence = Evidence(
        source="manual_upload" if file is not None else "analyst_note",
        finding_id=finding_id,
        assessment_id=finding.assessment_id,
        evidence_type=ev_type_enum,
        file_path=file_path,
        file_hash=file_hash,
        description=description or None,
        content=stored_content,
        sanitized=file is None,
        created_at=datetime.now(timezone.utc),
    )
    db.add(evidence)
    await db.flush()
    await db.refresh(evidence)
    await EventManager(db, finding.assessment_id).log(
        "evidence_added", f"Evidence added to {finding.finding_code}", finding_id=finding.id
    )

    logger.info(
        "Evidence added to finding %s: type=%s file=%s",
        finding_id, evidence_type, file_path or "inline",
    )
    return EvidenceResponse.model_validate(evidence)


@router.get("/evidence/{evidence_id}", response_model=EvidenceResponse)
async def get_evidence(evidence_id: str, db: AsyncSession = Depends(get_db)) -> EvidenceResponse:
    result = await db.execute(select(Evidence).where(Evidence.id == evidence_id))
    ev = result.scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=404, detail="Evidence not found")
    return EvidenceResponse.model_validate(ev)


@router.get("/evidence/{evidence_id}/download")
async def download_evidence(evidence_id: str, db: AsyncSession = Depends(get_db)) -> Response:
    result = await db.execute(select(Evidence).where(Evidence.id == evidence_id))
    ev = result.scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=404, detail="Evidence not found")

    if ev.file_path:
        data = get_evidence_content(ev.file_path)
        if data is None:
            raise HTTPException(status_code=404, detail="Evidence file not found on disk")
        if ev.file_hash and hashlib.sha256(data).hexdigest() != ev.file_hash:
            raise HTTPException(409, "Evidence integrity check failed")
        if ev.content or ev.evidence_type == EvidenceType.SCANNER_OUTPUT:
            data = _sanitize_text(data.decode("utf-8", errors="replace")).encode()
        filename = quote(PureWindowsPath(ev.file_path).name)
        return Response(
            content=data,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f"attachment; filename*=UTF-8''{filename}"},
        )
    elif ev.content:
        if ev.file_hash and hashlib.sha256(ev.content.encode()).hexdigest() != ev.file_hash:
            raise HTTPException(409, "Evidence integrity check failed")
        return Response(
            content=_sanitize_text(ev.content).encode("utf-8"),
            media_type="text/plain",
            headers={"Content-Disposition": 'attachment; filename="evidence.txt"'},
        )
    raise HTTPException(status_code=404, detail="No content for this evidence item")


@router.delete("/evidence/{evidence_id}", status_code=204)
async def delete_evidence(evidence_id: str, db: AsyncSession = Depends(get_db)) -> None:
    result = await db.execute(select(Evidence).where(Evidence.id == evidence_id))
    ev = result.scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=404, detail="Evidence not found")
    if ev.file_path:
        delete_evidence_file(ev.file_path)
    await EventManager(db, ev.assessment_id).log("evidence_deleted", f"Evidence {ev.id} removed from finding {ev.finding_id}", finding_id=ev.finding_id)
    await db.delete(ev)
    await db.flush()


@router.post("/findings/{finding_id}/capture-evidence", deprecated=True)
async def capture_evidence(finding_id: str) -> None:
    """Remote capture is disabled because finding URLs are user-controlled."""
    raise HTTPException(status_code=410, detail="Upload a file or add a note instead.")
