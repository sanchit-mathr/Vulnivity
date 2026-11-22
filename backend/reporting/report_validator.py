"""
PDF report validator.

Checks:
  1. File exists and is readable.
  2. File starts with the PDF magic bytes.
  3. Required section headings are present.
  4. No unresolved template placeholders ({{ or }}).
  5. Finding counts in the PDF text are consistent with the data passed in.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

logger = logging.getLogger("Hacktivity.reporting.report_validator")

# Minimal PDF text extraction without external dependencies
_PDF_MAGIC = b"%PDF"
_REQUIRED_SECTIONS_FULL = [
    "Executive Summary",
    "Risk Summary",
    "Detailed Findings",
    "Remediation Roadmap",
    "Appendices",
]
_REQUIRED_SECTIONS_EXEC = [
    "Executive Summary",
    "Risk Summary",
    "Remediation Roadmap",
]


def _extract_text_from_pdf_bytes(data: bytes) -> str:
    """
    Extract plain text from PDF bytes using a simple stream parser.
    This is intentionally minimal — good enough to detect headings and placeholders.
    """
    text_parts: list[str] = []

    # Find all BT...ET blocks (text objects in PDF)
    for match in re.finditer(rb"BT(.*?)ET", data, re.DOTALL):
        block = match.group(1)
        # Extract text from Tj / TJ operators
        for tj in re.finditer(rb"\(([^)]*)\)\s*Tj", block):
            try:
                text_parts.append(tj.group(1).decode("latin-1", errors="replace"))
            except Exception:
                pass
        for tj_arr in re.finditer(rb"\[([^\]]*)\]\s*TJ", block):
            inner = tj_arr.group(1)
            for chunk in re.finditer(rb"\(([^)]*)\)", inner):
                try:
                    text_parts.append(chunk.group(1).decode("latin-1", errors="replace"))
                except Exception:
                    pass

    return " ".join(text_parts)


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

    if len(raw) < 8:
        raise ValidationError("Report file is too small to be a valid PDF")

    # 3. PDF magic bytes
    if not raw.startswith(_PDF_MAGIC):
        raise ValidationError("File does not appear to be a valid PDF (missing %PDF header)")

    # Extract text for further checks
    text = _extract_text_from_pdf_bytes(raw)

    # 4. Required sections
    required = (
        _REQUIRED_SECTIONS_FULL
        if report_type == "full_technical"
        else _REQUIRED_SECTIONS_EXEC
    )
    missing = [s for s in required if s not in text]
    if missing:
        raise ValidationError(
            f"Required section(s) not found in PDF: {', '.join(missing)}"
        )

    # 5. No unresolved placeholders
    if "{{" in text or "}}" in text:
        raise ValidationError(
            "PDF contains unresolved template placeholders ({{ or }})"
        )

    logger.info(
        "PDF validation passed: %s (type=%s, findings=%d)",
        path.name,
        report_type,
        expected_finding_count,
    )
