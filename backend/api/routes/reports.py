"""Report generation and download routes."""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.schemas.report_schemas import (
    ReportGenerateRequest,
    ReportListResponse,
    ReportResponse,
)
from backend.config import settings
from backend.core.event_manager import EventManager
from backend.core.settings_service import get_effective_settings
from backend.database.database import get_db
from backend.database.models import Assessment, Report, ReportStatus
from backend.reporting.report_generator import generate_report

logger = logging.getLogger("Vulnivity.api.reports")
router = APIRouter(tags=["Reports"])


# ---------------------------------------------------------------------------
# Generate a report for an assessment
# ---------------------------------------------------------------------------

@router.post(
    "/assessments/{assessment_id}/reports",
    response_model=ReportResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_report(
    assessment_id: str,
    payload: ReportGenerateRequest,
    db: AsyncSession = Depends(get_db),
) -> ReportResponse:
    """Generate a new report for the given assessment."""
    # Check assessment exists
    result = await db.execute(
        select(Assessment).where(Assessment.id == assessment_id)
    )
    if result.scalar_one_or_none() is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    defaults = await get_effective_settings(db)
    try:
        report = await generate_report(
            db=db,
            assessment_id=assessment_id,
            report_type=payload.report_type,
            prepared_by=payload.prepared_by,
            classification=(payload.classification if "classification" in payload.model_fields_set
                            else defaults["report_classification"]),
            organization_override=defaults["report_organization"] or None,
        )
        await EventManager(db, report.assessment_id).log(
            "report_generated", f"Generated {report.report_code} version {report.report_version}"
        )
        await db.commit()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        await db.commit()  # commit the FAILED status update
        logger.error("code=REPORTS-500 operation=generation exception=%s", type(exc).__name__)
        raise HTTPException(
            status_code=500,
            detail="Report generation failed. Review server diagnostics.",
        ) from exc

    return ReportResponse.model_validate(report)


# ---------------------------------------------------------------------------
# List all reports
# ---------------------------------------------------------------------------

@router.get("/reports", response_model=ReportListResponse)
async def list_reports(
    assessment_id: str | None = None,
    db: AsyncSession = Depends(get_db),
) -> ReportListResponse:
    """List all reports, optionally filtered by assessment."""
    query = select(Report).order_by(Report.created_at.desc())
    if assessment_id:
        query = query.where(Report.assessment_id == assessment_id)
    result = await db.execute(query)
    reports = result.scalars().all()
    return ReportListResponse(
        items=[ReportResponse.model_validate(r) for r in reports],
        total=len(reports),
    )


# ---------------------------------------------------------------------------
# Get a single report
# ---------------------------------------------------------------------------

@router.get("/reports/{report_id}", response_model=ReportResponse)
async def get_report(
    report_id: str,
    db: AsyncSession = Depends(get_db),
) -> ReportResponse:
    result = await db.execute(select(Report).where(Report.id == report_id))
    report = result.scalar_one_or_none()
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return ReportResponse.model_validate(report)


# ---------------------------------------------------------------------------
# Download PDF
# ---------------------------------------------------------------------------

@router.get("/reports/{report_id}/download")
async def download_report(
    report_id: str,
    db: AsyncSession = Depends(get_db),
) -> Response:
    result = await db.execute(select(Report).where(Report.id == report_id))
    report = result.scalar_one_or_none()
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found")

    if report.status != ReportStatus.COMPLETED:
        raise HTTPException(
            status_code=409,
            detail=f"Report is not ready for download (status: {report.status})",
        )

    if not report.file_path:
        raise HTTPException(status_code=404, detail="Report file path not recorded")

    path = Path(report.file_path).resolve()
    if not path.is_relative_to(settings.reports_dir.resolve()) or not path.is_file():
        raise HTTPException(404, "Report unavailable")
    data = path.read_bytes()
    if report.file_hash and hashlib.sha256(data).hexdigest() != report.file_hash:
        raise HTTPException(409, "Report integrity check failed")
    return Response(data, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{path.name}"',
    })


# ---------------------------------------------------------------------------
# Regenerate an existing report
# ---------------------------------------------------------------------------

@router.post("/reports/{report_id}/regenerate", response_model=ReportResponse)
async def regenerate_report(
    report_id: str,
    db: AsyncSession = Depends(get_db),
) -> ReportResponse:
    """Regenerate a report using the same parameters as the original."""
    result = await db.execute(select(Report).where(Report.id == report_id))
    old_report = result.scalar_one_or_none()
    if old_report is None:
        raise HTTPException(status_code=404, detail="Report not found")

    meta = old_report.metadata_ or {}
    prepared_by = old_report.generated_by or "Vulnivity"
    classification = meta.get("classification", "CONFIDENTIAL")
    organization_override = meta.get("organization_override")

    try:
        new_report = await generate_report(
            db=db,
            assessment_id=old_report.assessment_id,
            report_type=old_report.report_type,
            prepared_by=prepared_by,
            classification=classification,
            organization_override=organization_override,
        )
        await EventManager(db, new_report.assessment_id).log(
            "report_generated", f"Generated {new_report.report_code} version {new_report.report_version}"
        )
        await db.commit()
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        await db.commit()
        logger.error("code=REPORTS-500 operation=regeneration exception=%s", type(exc).__name__)
        raise HTTPException(
            status_code=500,
            detail="Report regeneration failed. Review server diagnostics.",
        ) from exc

    return ReportResponse.model_validate(new_report)
