"""
Report data assembler.

Pulls all assessment data from the database and builds a single
ReportData object that the PDF generator consumes.
Never invents data — missing fields are explicitly marked as
"Requires reviewer input" rather than fabricated.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.display import display_location
from backend.api.schemas.finding_schemas import FindingResponse
from backend.core.event_manager import job_error_code, mapping_summary, public_message
from backend.core.finding_normalizer import _sanitize_text
from backend.database.models import (
    Assessment,
    Asset,
    CoverageEntry,
    Endpoint,
    Evidence,
    Finding,
    ScanJob,
    Technology,
)

logger = logging.getLogger("Vulnivity.reporting.report_data")

PLACEHOLDER = "Requires reviewer input"


# ---------------------------------------------------------------------------
# Tool derivation helpers (DEC-012)
# ---------------------------------------------------------------------------

def _derive_tools_used(scan_jobs: Sequence[Any]) -> list[dict]:
    """
    Derive the tools_used list from actual ScanJob records (DEC-012).
    Uses scanner_records stored in configuration_snapshot where available;
    omit tools without recorded execution.
    """
    tools: list[dict] = []

    for job in scan_jobs:
        snap = job.configuration_snapshot or {}

        # Use fine-grained scanner records when available (set by orchestrator)
        if "scanner_records" in snap:
            for rec in snap["scanner_records"] or []:
                scanner_name = rec.get("scanner", "")
                if not scanner_name:
                    continue
                tools.append({
                    "name": scanner_name,
                    "purpose": _scanner_purpose(scanner_name),
                    "status": rec.get("state", "unknown"),
                    "result_count": rec.get("result_count"),
                    "job_id": job.id,
                    "exit_code": rec.get("exit_code"),
                    "reason": rec.get("reason"),
                    "source": rec.get("source"),
                    "started_at": rec.get("started_at"),
                    "completed_at": rec.get("completed_at"),
                    "duration_seconds": rec.get("duration_seconds"),
                })
        elif job.tool_name:
            tools.append({
                "name": job.tool_name,
                "purpose": _scanner_purpose(job.tool_name),
                "status": getattr(job.status, "value", job.status),
                "result_count": None,
                "job_id": job.id,
                "exit_code": job.exit_code,
                "reason": job.error_message,
                "source": "scan_job",
                "started_at": job.started_at.isoformat() if job.started_at else None,
                "completed_at": job.completed_at.isoformat() if job.completed_at else None,
                "duration_seconds": job.duration_seconds,
            })

    return tools


def _scanner_purpose(name: str) -> str:
    _map = {
        "zap": "Passive web application scanning",
        "nuclei": "Template-based vulnerability detection",
        "testssl": "TLS/SSL configuration assessment",
        "subfinder": "Subdomain discovery",
        "httpx": "Live host detection",
        "katana": "Web crawling and endpoint discovery",
        "nmap": "Port and service discovery",
    }
    return _map.get(name.lower(), name)


@dataclass
class ReportFinding:
    finding_code: str
    title: str
    severity: str
    validation_status: str
    confidence: str | None
    description: str
    affected_endpoint: str
    affected_parameter: str | None
    owasp_mappings: list[str]
    cwe_ids: list[str]
    cve_ids: list[str]
    cvss_version: str | None
    cvss_score: float | None
    cvss_vector: str | None
    technical_impact: str
    business_impact: str
    root_cause: str
    reproduction_steps: str
    remediation_guidance: str
    validation_notes: str
    retest_status: str
    discovered_by: str | None
    affected_asset: str | None = None
    category: str | None = None
    severity_rationale: str = ""
    derived_fields: list[str] = field(default_factory=list)
    evidence_items: list[dict] = field(default_factory=list)
    references: list[str] = field(default_factory=list)


@dataclass
class ReportData:
    # Meta
    report_type: str               # executive_summary | full_technical
    report_id: str
    report_version: int
    generated_at: datetime
    organization: str
    prepared_by: str

    # Assessment
    assessment: dict               # raw assessment fields
    assessment_code: str
    target_url: str
    environment: str
    scan_profile: str
    started_at: datetime | None
    completed_at: datetime | None
    scope_entries: list[dict]
    scope_snapshot: list[dict]
    owasp_standards: list[str]

    # Findings
    findings: list[ReportFinding]
    finding_counts: dict[str, int]  # severity → count

    # Recon
    assets: list[dict]
    endpoints: list[dict]
    technologies: list[dict]

    # Tools used
    tools_used: list[dict]

    # Coverage
    coverage_entries: list[dict]

    # Activity summary
    phase_summary: list[dict]

    # Settings
    classification: str = "CONFIDENTIAL"


async def build_report_data(
    db: AsyncSession,
    assessment_id: str,
    report_id: str,
    report_type: str,
    report_version: int,
    prepared_by: str,
    organization_override: str | None = None,
    classification: str = "CONFIDENTIAL",
) -> ReportData:
    """
    Assemble all data for a report from the database.
    Returns a ReportData instance ready for the PDF generator.
    """
    # Assessment
    from sqlalchemy.orm import selectinload
    result = await db.execute(
        select(Assessment)
        .where(Assessment.id == assessment_id)
        .options(selectinload(Assessment.scope_entries))
    )
    assessment = result.scalar_one_or_none()
    if assessment is None:
        raise ValueError(f"Assessment {assessment_id} not found")

    # Findings (all, ordered by severity)
    _SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    findings_result = await db.execute(
        select(Finding).where(Finding.assessment_id == assessment_id)
    )
    raw_findings = sorted(
        findings_result.scalars().all(),
        key=lambda f: _SEVERITY_ORDER.get(f.severity, 99)
    )

    # Evidence per finding
    evidence_result = await db.execute(
        select(Evidence).where(Evidence.assessment_id == assessment_id)
    )
    evidence_by_finding: dict[str, list[dict]] = {}
    for ev in evidence_result.scalars().all():
        evidence_by_finding.setdefault(ev.finding_id, []).append({
            "id": ev.id,
            "type": getattr(ev.evidence_type, "value", ev.evidence_type),
            "description": _sanitize_text(ev.description or ""),
            "content": _sanitize_text(ev.content) if ev.content else None,
            "file_hash": ev.file_hash,
            "file_path": ev.file_path,
            "sanitized": ev.sanitized,
        })

    # Build ReportFinding objects
    report_findings: list[ReportFinding] = []
    finding_counts: dict[str, int] = {
        "critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0
    }
    for stored in raw_findings:
        f = FindingResponse.model_validate(stored)
        finding_counts[f.severity] = finding_counts.get(f.severity, 0) + 1
        report_findings.append(ReportFinding(
            derived_fields=f.derived_fields,
            affected_asset=display_location(f.affected_asset),
            category=f.vulnerability_type,
            severity_rationale=f.severity_rationale or "",
            finding_code=f.finding_code,
            title=f.title,
            severity=f.severity,
            validation_status=getattr(f.validation_status, "value", f.validation_status),
            confidence=f.confidence,
            description=f.description or PLACEHOLDER,
            affected_endpoint=display_location(f.affected_endpoint) or "—",
            affected_parameter=f.affected_parameter,
            owasp_mappings=f.owasp_mappings or [],
            cwe_ids=f.cwe_ids or [],
            cve_ids=f.cve_ids or [],
            cvss_version=f.cvss_version,
            cvss_score=f.cvss_score,
            cvss_vector=f.cvss_vector,
            technical_impact=f.technical_impact or PLACEHOLDER,
            business_impact=f.business_impact or PLACEHOLDER,
            root_cause=f.root_cause or PLACEHOLDER,
            reproduction_steps=f.reproduction_steps or PLACEHOLDER,
            remediation_guidance=f.remediation_guidance or PLACEHOLDER,
            validation_notes=f.validation_notes or "",
            retest_status=getattr(f.retest_status, "value", f.retest_status),
            discovered_by=f.discovered_by,
            evidence_items=evidence_by_finding.get(f.id, []),
            references=f.references or [],
        ))

    # Assets, Endpoints, Technologies
    assets_result = await db.execute(
        select(Asset).where(Asset.assessment_id == assessment_id).limit(200)
    )
    assets = [
        {
            "type": a.asset_type,
            "value": a.asset_value,
            "source": a.discovery_source,
            "scope_status": a.scope_status,
            "scan_status": a.scan_status,
            "exposure_score": a.exposure_score,
        }
        for a in assets_result.scalars().all()
    ]

    endpoints_result = await db.execute(
        select(Endpoint)
        .where(Endpoint.assessment_id == assessment_id)
        .order_by(Endpoint.priority_score.desc(), Endpoint.discovered_at.asc())
        .limit(500)
    )
    endpoints = [
        {
            "url": e.url,
            "method": e.http_method,
            "status": e.status_code,
            "source": e.discovery_source,
            "category": e.endpoint_category,
            "priority_score": e.priority_score,
            "priority_tier": e.priority_tier,
        }
        for e in endpoints_result.scalars().all()
    ]

    tech_result = await db.execute(
        select(Technology).where(Technology.assessment_id == assessment_id)
    )
    technologies = [
        {
            "name": t.technology_name,
            "version": t.version,
            "confidence": t.confidence,
            "source": t.detection_source,
            "category": t.category,
        }
        for t in tech_result.scalars().all()
    ]

    # Scan jobs (phases) — query once and reuse
    jobs_result = await db.execute(
        select(ScanJob).where(ScanJob.assessment_id == assessment_id)
        .order_by(ScanJob.created_at)
    )
    scan_jobs = jobs_result.scalars().all()

    phase_summary = []
    for j in scan_jobs:
        entry = {
            "module": j.module_name.replace("_", " ").title(),
            "tool_name": j.tool_name,
            "status": j.status,
            "duration": round(j.duration_seconds, 2) if j.duration_seconds is not None else None,
            "error": public_message(j.error_message) if j.error_message else None,
            "error_code": job_error_code(j),
            "result_summary": mapping_summary(j.configuration_snapshot),
            "exit_code": j.exit_code,
        }
        # Include scanner execution records if present in configuration_snapshot
        if j.configuration_snapshot and "scanner_records" in j.configuration_snapshot:
            entry["scanner_records"] = j.configuration_snapshot["scanner_records"]
        phase_summary.append(entry)

    # Tools used — derived from actual scan job records (DEC-012)
    tools_used = _derive_tools_used(scan_jobs)

    # Coverage
    cov_result = await db.execute(
        select(CoverageEntry).where(CoverageEntry.assessment_id == assessment_id)
    )
    coverage = [
        {"category_id": c.category_id, "category_name": c.category_name,
         "status": ("unverified" if c.coverage_status == "tested"
                    and c.testing_method == "automated_scanner" else c.coverage_status),
         "standard": c.standard_version}
        for c in cov_result.scalars().all()
    ]

    # Scope
    scope_entries = [
        {"type": getattr(e.scope_type, "value", e.scope_type), "value": e.scope_value, "allowed": e.is_allowed,
         "description": e.description}
        for e in assessment.scope_entries
    ]
    scope_snapshot = assessment.scope_snapshot if isinstance(assessment.scope_snapshot, list) else scope_entries

    return ReportData(
        report_type=report_type,
        report_id=report_id,
        report_version=report_version,
        generated_at=datetime.now(UTC),
        organization=organization_override or assessment.organization,
        prepared_by=prepared_by,
        assessment={"id": assessment.id, "name": assessment.name},
        assessment_code=assessment.assessment_code,
        target_url=assessment.target_url,
        environment=getattr(assessment.environment, "value", assessment.environment),
        scan_profile=getattr(assessment.scan_profile, "value", assessment.scan_profile),
        started_at=assessment.started_at,
        completed_at=assessment.completed_at,
        scope_entries=scope_entries,
        scope_snapshot=scope_snapshot,
        owasp_standards=assessment.owasp_standards or ["OWASP Top 10:2025"],
        findings=report_findings,
        finding_counts=finding_counts,
        assets=assets,
        endpoints=endpoints,
        technologies=technologies,
        tools_used=tools_used,
        coverage_entries=coverage,
        phase_summary=phase_summary,
        classification=classification,
    )
