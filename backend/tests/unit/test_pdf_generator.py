"""
Unit tests for the PDF generator.

Uses synthetic fixture data only — no database, no network calls.
Verifies that:
  - generate_pdf() returns bytes for both report types
  - The returned bytes exceed 1 KB
  - The content starts with the ``%PDF-`` magic bytes
  - Writing to a file path creates a readable PDF file on disk
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from backend.reporting.pdf_generator import generate_pdf
from backend.reporting.report_data import ReportData, ReportFinding


# ---------------------------------------------------------------------------
# Shared fixture data
# ---------------------------------------------------------------------------

def _make_finding(n: int, severity: str = "high") -> ReportFinding:
    return ReportFinding(
        finding_code=f"F-{n:03d}",
        title=f"Test Finding {n}",
        severity=severity,
        validation_status="confirmed",
        confidence="high",
        description=f"Description for finding {n}.",
        affected_endpoint=f"https://example.com/endpoint/{n}",
        affected_parameter="id",
        owasp_mappings=["A01:2021"],
        cwe_ids=["CWE-79"],
        cve_ids=[],
        cvss_version="3.1",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        technical_impact="Information disclosure.",
        business_impact="Potential data exposure.",
        root_cause="Insufficient input validation.",
        reproduction_steps="1. Submit payload. 2. Observe response.",
        remediation_guidance="Implement server-side input validation.",
        validation_notes="Reproduced in test environment.",
        retest_status="pending",
        discovered_by="automated",
        evidence_items=[],
        references=["https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
    )


def _make_report_data(report_type: str) -> ReportData:
    findings = [
        _make_finding(1, "critical"),
        _make_finding(2, "high"),
        _make_finding(3, "medium"),
        _make_finding(4, "low"),
        _make_finding(5, "informational"),
    ]
    return ReportData(
        report_type=report_type,
        report_id="test-report-id-001",
        report_version=1,
        generated_at=datetime(2025, 1, 15, 10, 0, 0, tzinfo=timezone.utc),
        organization="Test Organisation Ltd",
        prepared_by="Automated Test Suite",
        assessment={"id": "test-assessment-001", "name": "Test Assessment"},
        assessment_code="VAPT-TEST-001",
        target_url="https://example.com",
        environment="staging",
        scan_profile="standard",
        started_at=datetime(2025, 1, 15, 8, 0, 0, tzinfo=timezone.utc),
        completed_at=datetime(2025, 1, 15, 9, 55, 0, tzinfo=timezone.utc),
        scope_entries=[
            {
                "type": "domain",
                "value": "example.com",
                "allowed": True,
                "description": "Primary target",
            }
        ],
        scope_snapshot=[],
        owasp_standards=["OWASP Top 10:2025"],
        findings=findings,
        finding_counts={
            "critical": 1,
            "high": 1,
            "medium": 1,
            "low": 1,
            "informational": 1,
        },
        assets=[
            {"type": "subdomain", "value": "app.example.com", "source": "subfinder"},
        ],
        endpoints=[
            {"url": "https://example.com/api/v1/users", "method": "GET", "status": 200,
             "source": "katana"},
        ],
        technologies=[
            {"name": "nginx", "version": "1.24", "confidence": 0.9, "source": "httpx"},
        ],
        tools_used=[
            {"name": "httpx", "purpose": "HTTP probing", "status": "executed"},
        ],
        coverage_entries=[
            {"category_id": "A01:2021", "category_name": "Broken Access Control",
             "status": "covered", "standard": "OWASP Top 10:2025"},
        ],
        phase_summary=[
            {"module": "Reconnaissance", "status": "completed", "duration": 12.3, "error": None},
            {"module": "Vulnerability Assessment", "status": "completed", "duration": 8.7, "error": None},
        ],
        classification="CONFIDENTIAL",
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestPdfGeneratorExecutiveSummary:
    """Tests for the executive_summary report type."""

    @pytest.fixture
    def pdf_bytes(self) -> bytes:
        data = _make_report_data("executive_summary")
        return generate_pdf(data)

    def test_returns_bytes(self, pdf_bytes: bytes):
        assert isinstance(pdf_bytes, bytes)

    def test_size_exceeds_1kb(self, pdf_bytes: bytes):
        assert len(pdf_bytes) > 1024, (
            f"PDF too small: {len(pdf_bytes)} bytes (expected > 1 KB)"
        )

    def test_pdf_magic_bytes(self, pdf_bytes: bytes):
        assert pdf_bytes[:5] == b"%PDF-", (
            f"File does not start with %PDF- header; got {pdf_bytes[:8]!r}"
        )

    def test_pdf_has_eof_marker(self, pdf_bytes: bytes):
        """A valid PDF must contain the %%EOF marker."""
        assert b"%%EOF" in pdf_bytes, "PDF missing %%EOF marker"

    def test_writes_to_file(self, pdf_bytes: bytes, tmp_path: Path):
        out = tmp_path / "exec_summary.pdf"
        data = _make_report_data("executive_summary")
        generate_pdf(data, output_path=out)
        assert out.exists()
        assert out.stat().st_size > 1024
        assert out.read_bytes()[:5] == b"%PDF-"


class TestPdfGeneratorFullTechnical:
    """Tests for the full_technical report type."""

    @pytest.fixture
    def pdf_bytes(self) -> bytes:
        data = _make_report_data("full_technical")
        return generate_pdf(data)

    def test_returns_bytes(self, pdf_bytes: bytes):
        assert isinstance(pdf_bytes, bytes)

    def test_size_exceeds_1kb(self, pdf_bytes: bytes):
        assert len(pdf_bytes) > 1024, (
            f"PDF too small: {len(pdf_bytes)} bytes (expected > 1 KB)"
        )

    def test_pdf_magic_bytes(self, pdf_bytes: bytes):
        assert pdf_bytes[:5] == b"%PDF-", (
            f"File does not start with %PDF- header; got {pdf_bytes[:8]!r}"
        )

    def test_pdf_has_eof_marker(self, pdf_bytes: bytes):
        assert b"%%EOF" in pdf_bytes

    def test_full_technical_larger_than_executive(self):
        """Full technical report should be larger than executive summary."""
        exec_data = _make_report_data("executive_summary")
        full_data = _make_report_data("full_technical")
        exec_pdf = generate_pdf(exec_data)
        full_pdf = generate_pdf(full_data)
        assert len(full_pdf) > len(exec_pdf), (
            "full_technical PDF should be larger than executive_summary PDF"
        )

    def test_writes_to_file(self, tmp_path: Path):
        out = tmp_path / "full_technical.pdf"
        data = _make_report_data("full_technical")
        generate_pdf(data, output_path=out)
        assert out.exists()
        assert out.stat().st_size > 1024
        assert out.read_bytes()[:5] == b"%PDF-"


class TestPdfGeneratorEdgeCases:
    """PDF generation with minimal / edge-case data."""

    def test_empty_findings(self):
        """Should not crash with no findings."""
        data = _make_report_data("executive_summary")
        data.findings = []
        data.finding_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
        pdf = generate_pdf(data)
        assert pdf[:5] == b"%PDF-"

    def test_empty_assets_endpoints_technologies(self):
        """Should not crash when recon produced no data."""
        data = _make_report_data("full_technical")
        data.assets = []
        data.endpoints = []
        data.technologies = []
        data.coverage_entries = []
        data.phase_summary = []
        pdf = generate_pdf(data)
        assert pdf[:5] == b"%PDF-"

    def test_unicode_in_finding_title(self):
        """Finding titles with unicode characters must not break PDF generation."""
        data = _make_report_data("executive_summary")
        data.findings[0].title = "SQL Injection — résumé café naïve"
        pdf = generate_pdf(data)
        assert pdf[:5] == b"%PDF-"

    def test_long_finding_description(self):
        """Very long descriptions should not crash the generator."""
        data = _make_report_data("full_technical")
        data.findings[0].description = "A" * 5000
        pdf = generate_pdf(data)
        assert pdf[:5] == b"%PDF-"


def test_recorded_category_editions():
    from backend.reporting.templates.owasp_coverage import recorded_categories

    data = _make_report_data("full_technical")
    data.findings = [_make_finding(1)]
    data.findings[0].owasp_mappings = ["A01:2021", "A01:2021", "A01:2025"]
    names, counts = recorded_categories(data)
    assert names == {"A01:2021": "Broken Access Control", "A01:2025": "Mapping only"}
    assert counts == {"A01:2021": 1, "A01:2025": 1}
