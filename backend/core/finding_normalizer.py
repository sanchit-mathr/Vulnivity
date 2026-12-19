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
  - Evidence records are auto-created from scanner output (DEC-009)
"""

from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import Evidence, EvidenceType, Finding, Severity, ValidationStatus

logger = logging.getLogger("Vulnivity.core.finding_normalizer")

# ---------------------------------------------------------------------------
# Secrets sanitization (DEC-009)
# ---------------------------------------------------------------------------

# Patterns that indicate a value should be redacted before persistence
_SECRET_PATTERNS = [
    re.compile(r"(?i)(?:[?&](?:token|key|sig|signature|session|sessionid|code|password|api[_-]?key)=)[^&\s]+"),
    re.compile(r"(?im)^\s*(?:proxy-authorization|authorization|cookie|set-cookie|x-api-key)\s*:[^\r\n]*"),
    # Authorization header — full value until end of line
    re.compile(r'(?im)^(authorization)\s*:\s*.+$'),
    # Bearer token inline (e.g. "Bearer eyJ...") — may appear mid-text
    re.compile(r'(?i)bearer\s+\S+'),
    # key=value or key: value patterns (single word value)
    re.compile(r'(?i)(password|passwd|secret|api[_-]?key|auth[_-]?token|id[_-]?token)\s*[:=]\s*\S+'),
    # access_token / refresh_token
    re.compile(r'(?i)(access[_-]?token|refresh[_-]?token)\s*[:=]\s*\S+'),
    # Cookie header
    re.compile(r'(?im)\b(?:set-)?cookie[ \t]*:[^\r\n]*'),
    re.compile(r"(?i)\b(?:PHPSESSID|JSESSIONID|sessionid)\s*=\s*[^;\s,]+"),
    # JWT-shaped tokens (3 base64 segments separated by dots, minimum realistic length)
    re.compile(r'[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{10,}'),
]
_REDACT_REPLACEMENT = "[REDACTED]"


def _sanitize_text(text: str) -> str:
    """Remove credentials, tokens, and secrets from free text."""
    if not text:
        return text
    from backend.core.logging_config import redact_api_credentials
    text = redact_api_credentials(text)
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(_REDACT_REPLACEMENT, text)
    return text


def _sanitize_dict(d: dict[str, Any]) -> dict[str, Any]:
    """Recursively sanitize all string values in a dict."""
    result: dict[str, Any] = {}
    for k, v in d.items():
        if re.fullmatch(r"(?i)(authorization|cookie|set-cookie|password|passwd|secret|(api|x-api|zap_api)[_.-]?key|((access|refresh|auth|id)[_-]?)?token)", k):
            result[k] = _REDACT_REPLACEMENT
        elif isinstance(v, str):
            result[k] = _sanitize_text(v)
        elif isinstance(v, dict):
            result[k] = _sanitize_dict(v)
        elif isinstance(v, list):
            result[k] = [
                _sanitize_dict(item) if isinstance(item, dict)
                else (_sanitize_text(item) if isinstance(item, str) else item)
                for item in v
            ]
        else:
            result[k] = v
    return result


@dataclass
class NormalizedFinding:
    """Common finding format used across all assessment modules."""
    rule_id: str
    title: str
    description: str
    severity: str                      # critical/high/medium/low/informational
    confidence: str                    # high/medium/low  (detection confidence, DEC-008)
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
    # DEC-008: separate detection source from validation method
    detection_source: str | None = None        # scanner / module that detected it
    detection_confidence: str | None = None    # detection confidence (may differ from overall)
    # HTTP context for evidence auto-creation (DEC-009)
    http_request: str | None = None
    http_response: str | None = None
    response_headers: dict[str, str] | None = None
    evidence_source: str = "automated"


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


async def persist_finding(
    db: AsyncSession,
    assessment_id: str,
    nf: NormalizedFinding,
) -> Finding | None:
    """
    Persist a NormalizedFinding to the database.
    Returns the Finding ORM object or None if it was a duplicate.

    Auto-creates Evidence records from scanner output (DEC-009).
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
        logger.debug("Duplicate finding skipped: %s", nf.rule_id)
        return None

    finding_code = await _next_code(db, assessment_id)
    severity = _SEVERITY_MAP.get(nf.severity.lower(), Severity.INFORMATIONAL)

    # DEC-008: preserve detection source and confidence separately
    detection_source = nf.detection_source or nf.discovered_by
    detection_confidence = nf.detection_confidence or nf.confidence

    finding = Finding(
        assessment_id=assessment_id,
        finding_code=finding_code,
        title=nf.title,
        description=nf.description,
        vulnerability_type=nf.vulnerability_type or nf.rule_id,
        severity=severity,
        confidence=detection_confidence,
        validation_status=ValidationStatus.POTENTIAL,
        affected_asset=None,
        affected_endpoint=nf.affected_url,
        affected_parameter=nf.affected_parameter,
        remediation_guidance=nf.remediation,
        owasp_mappings=nf.owasp_mappings or [],
        cwe_ids=nf.cwe_ids or [],
        cve_ids=nf.cve_ids or [],
        references=nf.references or [],
        discovered_by=detection_source,
        scanner_raw={
            "rule_id": nf.rule_id,
            "evidence": _sanitize_text(nf.evidence),
            "detection_source": detection_source,
            "detection_confidence": detection_confidence,
            **_sanitize_dict(nf.scanner_raw),
        },
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    db.add(finding)
    await db.flush()

    # --- Auto-create Evidence records (DEC-009) ---
    await _auto_create_evidence(db, assessment_id, finding, nf)

    logger.info(
        "Finding persisted: [%s] %s",
        finding_code, nf.severity,
    )
    return finding


async def _auto_create_evidence(
    db: AsyncSession,
    assessment_id: str,
    finding: Finding,
    nf: NormalizedFinding,
) -> None:
    """
    Auto-create Evidence rows from scanner output (DEC-009).
    Sanitizes content before persistence to remove credentials/tokens.
    Skips creation if evidence of the same type already exists for this finding.
    """
    now = datetime.now(UTC)

    async def _has_evidence(etype: EvidenceType) -> bool:
        result = await db.execute(
            select(Evidence.id).where(
                Evidence.finding_id == finding.id,
                Evidence.evidence_type == etype,
            ).limit(1)
        )
        return result.scalar_one_or_none() is not None

    # 1. Scanner output summary (from scanner_raw / evidence field)
    if nf.evidence or nf.scanner_raw:
        if not await _has_evidence(EvidenceType.SCANNER_OUTPUT):
            raw_summary = _build_scanner_summary(nf)
            sanitized_summary = _sanitize_text(raw_summary)
            ev = Evidence(
                finding_id=finding.id,
                assessment_id=assessment_id,
                evidence_type=EvidenceType.SCANNER_OUTPUT,
                description=f"Scanner output from {nf.discovered_by or 'unknown'}",
                content=sanitized_summary,
                sanitized=True,
                created_at=now,
            )
            ev.source = nf.evidence_source
            ev.file_hash = hashlib.sha256(sanitized_summary.encode()).hexdigest()
            db.add(ev)

    # 2. HTTP request (if available)
    if nf.http_request:
        if not await _has_evidence(EvidenceType.HTTP_REQUEST):
            sanitized_req = _sanitize_text(nf.http_request)
            ev = Evidence(
                finding_id=finding.id,
                assessment_id=assessment_id,
                evidence_type=EvidenceType.HTTP_REQUEST,
                description="HTTP request that triggered detection",
                content=sanitized_req,
                sanitized=True,
                created_at=now,
            )
            ev.source = "automated"
            ev.file_hash = hashlib.sha256(sanitized_req.encode()).hexdigest()
            db.add(ev)

    # 3. HTTP response excerpt (if available)
    if nf.http_response:
        if not await _has_evidence(EvidenceType.HTTP_RESPONSE):
            sanitized_resp = _sanitize_text(nf.http_response[:4096])
            ev = Evidence(
                finding_id=finding.id,
                assessment_id=assessment_id,
                evidence_type=EvidenceType.HTTP_RESPONSE,
                description="HTTP response excerpt",
                content=sanitized_resp,
                sanitized=True,
                created_at=now,
            )
            ev.source = "automated"
            ev.file_hash = hashlib.sha256(sanitized_resp.encode()).hexdigest()
            db.add(ev)

    # 4. Response headers (if available)
    if nf.response_headers:
        if not await _has_evidence(EvidenceType.RESPONSE_EXCERPT):
            sanitized_headers = _sanitize_dict(nf.response_headers)
            header_text = "\n".join(f"{k}: {v}" for k, v in sanitized_headers.items())
            ev = Evidence(
                finding_id=finding.id,
                assessment_id=assessment_id,
                evidence_type=EvidenceType.RESPONSE_EXCERPT,
                description="Response headers",
                content=header_text,
                sanitized=True,
                created_at=now,
            )
            ev.source = "automated"
            ev.file_hash = hashlib.sha256(header_text.encode()).hexdigest()
            db.add(ev)

    await db.flush()


def _build_scanner_summary(nf: NormalizedFinding) -> str:
    """Build a human-readable scanner output summary from a NormalizedFinding."""
    parts = [
        f"Scanner: {nf.discovered_by}",
        f"Rule: {nf.rule_id}",
        f"Target: {nf.affected_url}",
        f"Confidence: {nf.confidence}",
    ]
    if nf.evidence:
        parts.append(f"Evidence: {nf.evidence}")
    if nf.scanner_raw:
        # Include a subset of raw fields for auditability
        for key in ("description", "solution", "other_info", "template_id", "matched_at", "severity"):
            val = _sanitize_dict(nf.scanner_raw).get(key)
            if val:
                parts.append(f"{key.replace('_', ' ').title()}: {val}")
    return "\n".join(parts)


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
