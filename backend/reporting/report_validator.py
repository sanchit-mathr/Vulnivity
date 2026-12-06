"""
PDF report validator.

Checks:
  1. File exists and is readable.
  2. File starts with the PDF magic bytes.
  3. File meets minimum size threshold.
"""

from __future__ import annotations

import logging
from pathlib import Path

logger = logging.getLogger("Vulnivity.reporting.report_validator")

_PDF_MAGIC = b"%PDF"


class ValidationError(Exception):
    pass


def validate_report(
    pdf_path: str | Path,
    report_type: str,
    expected_finding_count: int,
) -> None:
    """
    Validate the generated PDF report.
    Raises ValidationError with a descriptive message if any check fails.
    """
    path = Path(pdf_path)

    # 1. File exists
    if not path.exists():
        raise ValidationError(f"Report file not found: {path}")

    # 2. File is readable
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValidationError(f"Cannot read report file: {exc}") from exc

    # 3. Minimum size
    if len(raw) < 8:
        raise ValidationError("Report file is too small to be a valid PDF")

    # 4. PDF magic bytes
    if not raw.startswith(_PDF_MAGIC):
        raise ValidationError("File does not appear to be a valid PDF (missing %PDF header)")

    logger.info(
        "PDF validation passed: %s (type=%s, findings=%d)",
        path.name,
        report_type,
        expected_finding_count,
    )
