"""
Finding normalizer.

Converts raw check results from assessment modules into the
Vulnivity normalized finding format and persists them to the database.

Rules:
  - Each finding gets a unique finding_code per assessment (VAPT-001, VAPT-002, …)
  - Duplicate detection: same (assessment, rule_id, affected_url) → skip
  - Severity and confidence are stored separately
  - Original module evidence is stored in scanner_raw
  - Validation status starts as 'potential' — human review required
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import Finding, Severity, ValidationStatus

logger = logging.getLogger("Vulnivity.core.finding_normalizer")


@dataclass
class NormalizedFinding:
    """Common finding format used across all assessment modules."""
    rule_id: str
    title: str
    description: str
    severity: str                      # critical/high/medium/low/informational
    confidence: str                    # high/medium/low
    evidence: str
    remediation: str
    affected_url: str
    affected_parameter: str | None = None
    vulnerability_type: str | None = None
    owasp_mappings: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    scanner_raw: dict[str, Any] = field(default_factory=dict)
    discovered_by: str = "config_check"


_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFORMATIONAL,
}


async def _next_code(db: AsyncSession, assessment_id: str) -> str:
    result = await db.execute(
        select(func.count(Finding.id)).where(Finding.assessment_id == assessment_id)
    )
    n = result.scalar_one()
    return f"VAPT-{n + 1:03d}"


async def _already_exists(
    db: AsyncSession,
    assessment_id: str,
    rule_id: str,
    affected_url: str,
) -> bool:
    # Store rule_id in scanner_raw["rule_id"] — check by title + url for a simpler query
    result = await db.execute(
        select(Finding.id).where(
            Finding.assessment_id == assessment_id,
            Finding.affected_endpoint == affected_url,
            Finding.finding_code.like("VAPT-%"),
        ).where(
            Finding.title.contains(rule_id) | (Finding.scanner_raw.cast("TEXT").contains(rule_id))
        )
    )
    return result.scalar_one_or_none() is not None


async def persist_finding(
    db: AsyncSession,
    assessment_id: str,
    nf: NormalizedFinding,
) -> Finding | None:
    """
    Persist a NormalizedFinding to the database.
    Returns the Finding ORM object or None if it was a duplicate.
    """
    # Dedup: same rule + same URL for this assessment
    existing = await db.execute(
        select(Finding).where(
            Finding.assessment_id == assessment_id,
            Finding.affected_endpoint == nf.affected_url,
            Finding.title == nf.title,
        )
    )
    if existing.scalar_one_or_none() is not None:
        logger.debug("Duplicate finding skipped: %s @ %s", nf.rule_id, nf.affected_url)
        return None

    finding_code = await _next_code(db, assessment_id)
    severity = _SEVERITY_MAP.get(nf.severity.lower(), Severity.INFORMATIONAL)

    finding = Finding(
        assessment_id=assessment_id,
        finding_code=finding_code,
        title=nf.title,
        description=nf.description,
        vulnerability_type=nf.vulnerability_type or nf.rule_id,
        severity=severity,
        confidence=nf.confidence,
        validation_status=ValidationStatus.POTENTIAL,
        affected_asset=None,
        affected_endpoint=nf.affected_url,
        affected_parameter=nf.affected_parameter,
        remediation_guidance=nf.remediation,
        owasp_mappings=nf.owasp_mappings or [],
        cwe_ids=nf.cwe_ids or [],
        cve_ids=nf.cve_ids or [],
        references=nf.references or [],
        discovered_by=nf.discovered_by,
        scanner_raw={"rule_id": nf.rule_id, "evidence": nf.evidence, **nf.scanner_raw},
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db.add(finding)
    await db.flush()
    logger.info(
        "Finding persisted: [%s] %s (%s) @ %s",
        finding_code, nf.title, nf.severity, nf.affected_url,
    )
    return finding


async def persist_findings_batch(
    db: AsyncSession,
    assessment_id: str,
    findings: list[NormalizedFinding],
) -> int:
    """Persist a list of NormalizedFinding objects. Returns the count saved."""
    saved = 0
    for nf in findings:
        result = await persist_finding(db, assessment_id, nf)
        if result is not None:
            saved += 1
    return saved
