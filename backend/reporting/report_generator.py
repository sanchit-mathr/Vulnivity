"""
Report generation orchestrator.

Validates input, calls the PDF builder, saves the file, hashes it,
and persists a Report record to the database.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings
from backend.database.models import Assessment, Report, ReportStatus, ReportType
from backend.reporting.pdf_generator import generate_pdf
from backend.reporting.report_data import build_report_data
from backend.reporting.report_validator import ValidationError, validate_report

if TYPE_CHECKING:
    from backend.reporting.report_data import ReportData

logger = logging.getLogger("Vulnivity.reporting.report_generator")


def validate_report_data(report_data: ReportData, report_type: str) -> None:
    """
    Validate report data before PDF generation.
    Raises ValidationError if critical data is missing.
    """
    if not report_data.assessment:
        raise ValidationError("No assessment data available for report")
    if report_type == "full_technical" and not report_data.findings:
        pass  # Zero findings is valid


async def _next_report_version(db: AsyncSession, assessment_id: str, report_type: str) -> int:
    """Return the next version number for this assessment+type combination."""
    result = await db.execute(
        select(func.max(Report.report_version))
        .where(
            Report.assessment_id == assessment_id,
            Report.report_type == report_type,
        )
    )
    return (result.scalar_one() or 0) + 1


async def generate_report(
    db: AsyncSession,
    assessment_id: str,
    report_type: str,
    prepared_by: str,
    classification: str = "CONFIDENTIAL",
    organization_override: str | None = None,
) -> Report:
    """
    Full report generation pipeline:
    1. Create a Report record with status=GENERATING
    2. Build report data
    3. Generate PDF
    4. Validate PDF
    5. Save file and update record with COMPLETED status

    Returns the completed Report ORM object.
    Raises on any error (record status is set to FAILED).
    """
    # Validate assessment exists
    result = await db.execute(
        select(Assessment).where(Assessment.id == assessment_id)
    )
    assessment = result.scalar_one_or_none()
    if assessment is None:
        raise ValueError(f"Assessment {assessment_id} not found")

    # Validate report type
    try:
        report_type_enum = ReportType(report_type)
    except ValueError as exc:
        raise ValueError(
            f"Invalid report_type '{report_type}'. Must be 'executive_summary' or 'full_technical'."
        ) from exc

    # Create pending Report record
    report_id = str(uuid.uuid4())
    report_code = f"RPT-{assessment.assessment_code}-{report_type_enum.value[:4].upper()}"
    version = await _next_report_version(db, assessment_id, report_type_enum)

    report = Report(
        id=report_id,
        assessment_id=assessment_id,
        report_code=report_code,
        report_type=report_type_enum,
        report_version=version,
        generated_by=prepared_by,
        status=ReportStatus.GENERATING,
        metadata_={
            "classification": classification,
            "organization_override": organization_override,
        },
    )
    db.add(report)
    await db.flush()

    output_path: Path | None = None

    try:
        # Build data
        logger.info("Building report data for assessment %s", assessment_id)
        report_data = await build_report_data(
            db=db,
            assessment_id=assessment_id,
            report_id=report_id,
            report_type=report_type_enum.value,
            report_version=version,
            prepared_by=prepared_by,
            organization_override=organization_override,
            classification=classification,
        )

        # Validate report data before generation
        validate_report_data(report_data, report_type_enum.value)

        # Determine output path
        reports_dir = settings.reports_dir / assessment.assessment_code
        reports_dir.mkdir(parents=True, exist_ok=True)
        filename = f"{report_code}_v{version}_{report_id}.pdf"
        output_path = reports_dir / filename

        # Generate PDF
        logger.info("Generating PDF: %s", output_path)
        generate_pdf(report_data, output_path=output_path)

        # Validate PDF
        validate_report(
            pdf_path=output_path,
            report_type=report_type_enum.value,
            expected_finding_count=sum(report_data.finding_counts.values()),
        )

        # Compute SHA-256 hash
        pdf_bytes = output_path.read_bytes()
        file_hash = hashlib.sha256(pdf_bytes).hexdigest()

        # Update record
        report.file_path = str(output_path)
        report.file_hash = file_hash
        report.metadata_ = {
            **(report.metadata_ or {}),
            "size_bytes": len(pdf_bytes),
            "content_type": "application/pdf",
            "finding_counts": report_data.finding_counts,
        }
        report.generated_at = datetime.now(UTC)
        report.status = ReportStatus.COMPLETED
        await db.flush()

        logger.info(
            "Report %s generated successfully: %s (%d bytes, SHA256=%s...)",
            report_code, output_path.name, len(pdf_bytes), file_hash[:8],
        )
        return report

    except Exception as exc:
        logger.error("code=REPORTS-500 assessment=%s exception=%s", assessment_id, type(exc).__name__)
        report.status = ReportStatus.FAILED
        report.metadata_ = {
            **(report.metadata_ or {}),
            "error": "Report generation failed. Review server diagnostics.",
        }
        await db.flush()
        raise
