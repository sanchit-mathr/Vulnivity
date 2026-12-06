"""
Evidence management routes.

POST /findings/{id}/evidence        — upload a file or add a text note
GET  /findings/{id}/evidence        — list evidence for a finding
GET  /evidence/{id}                 — get evidence metadata
GET  /evidence/{id}/download        — download evidence file
DELETE /evidence/{id}               — delete evidence item
"""

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.evidence_manager import (
    delete_evidence_file,
    get_evidence_content,
    save_evidence_file,
    save_text_evidence,
)
from backend.database.database import get_db
from backend.database.models import Assessment, Evidence, EvidenceType, Finding
from backend.database.repositories import AssessmentRepository

logger = logging.getLogger("Vulnivity.api.evidence")
router = APIRouter(tags=["Evidence"])


class EvidenceResponse(BaseModel):
    id: str
    finding_id: str
    assessment_id: str
    evidence_type: str
    file_path: str | None
    file_hash: str | None
    description: str | None
    content: str | None
    sanitized: bool
    created_at: datetime
    model_config = {"from_attributes": True}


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
    stored_content: str | None = content

    if file is not None:
        raw = await file.read()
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
    elif content:
        # Text-only evidence (HTTP captures, notes)
        try:
            ev_type = EvidenceType(evidence_type)
        except ValueError:
            ev_type = EvidenceType.MANUAL_NOTE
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
        finding_id=finding_id,
        assessment_id=finding.assessment_id,
        evidence_type=ev_type_enum,
        file_path=file_path,
        file_hash=file_hash,
        description=description or None,
        content=stored_content,
        sanitized=False,
        created_at=datetime.now(timezone.utc),
    )
    db.add(evidence)
    await db.flush()
    await db.refresh(evidence)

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
        filename = ev.file_path.split("/")[-1] if ev.file_path else "evidence"
        return Response(
            content=data,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    elif ev.content:
        return Response(
            content=ev.content.encode("utf-8"),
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
    await db.delete(ev)
    await db.flush()


@router.post(
    "/findings/{finding_id}/capture-evidence",
    response_model=EvidenceResponse,
    status_code=status.HTTP_201_CREATED,
)
async def capture_evidence(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
) -> EvidenceResponse:
    """
    4f: Capture evidence from the finding's affected URL.

    Sends an HTTP GET to the affected URL (scope is not checked here — the URL
    came from an already-scoped finding), captures response headers and a
    truncated body (first 4096 bytes), and stores them as evidence.
    """
    import httpx as _httpx

    finding_result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = finding_result.scalar_one_or_none()
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    target_url = finding.affected_endpoint
    if not target_url:
        raise HTTPException(status_code=400, detail="Finding has no affected endpoint to probe")

    assessment_result = await db.execute(
        select(Assessment.assessment_code).where(Assessment.id == finding.assessment_id)
    )
    assessment_code = assessment_result.scalar_one_or_none()
    if not assessment_code:
        raise HTTPException(status_code=404, detail="Assessment not found")

    # Probe the target
    try:
        async with _httpx.AsyncClient(
            follow_redirects=True, timeout=10, verify=False  # noqa: S501
        ) as client:
            response = await client.get(target_url, headers={"User-Agent": "Vulnivity-EvidenceCapture/1.0"})
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Could not reach target URL: {exc}")

    # Build capture content: status line + headers + truncated body
    headers_text = "\n".join(f"{k}: {v}" for k, v in response.headers.items())
    body_preview = response.text[:4096]
    captured_content = (
        f"HTTP {response.status_code} {response.reason_phrase}\n"
        f"{headers_text}\n\n"
        f"[Body (first 4096 bytes)]\n{body_preview}"
    )

    description = f"Captured evidence from {target_url} (HTTP {response.status_code})"

    evidence = Evidence(
        finding_id=finding_id,
        assessment_id=finding.assessment_id,
        evidence_type=EvidenceType.HTTP_RESPONSE,
        file_path=None,
        file_hash=None,
        description=description,
        content=captured_content,
        sanitized=False,
    )
    db.add(evidence)
    await db.flush()
    await db.refresh(evidence)

    logger.info("Evidence captured from %s for finding %s", target_url, finding_id)
    return EvidenceResponse.model_validate(evidence)
