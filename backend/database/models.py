"""
SQLAlchemy ORM models for Vulnivity.
All timestamps are stored in UTC.
"""

import uuid
from datetime import UTC, datetime
from enum import Enum as PyEnum

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database.database import Base


def _now() -> datetime:
    return datetime.now(UTC)


def _uuid() -> str:
    return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class AssessmentStatus(str, PyEnum):
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELED = "canceled"
    ARCHIVED = "archived"


class ScanProfile(str, PyEnum):
    PASSIVE = "passive"
    STANDARD = "standard"
    COMPREHENSIVE = "comprehensive"


class Environment(str, PyEnum):
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"
    OTHER = "other"


class ScopeType(str, PyEnum):
    DOMAIN = "domain"
    HOSTNAME = "hostname"
    IP_ADDRESS = "ip_address"
    CIDR = "cidr"
    PORT = "port"
    URL_PATH = "url_path"
    EXCLUSION = "exclusion"


class JobStatus(str, PyEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELED = "canceled"
    SKIPPED = "skipped"


class Severity(str, PyEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class ValidationStatus(str, PyEnum):
    POTENTIAL = "potential"
    UNDER_INVESTIGATION = "under_investigation"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    NOT_REPRODUCIBLE = "not_reproducible"
    ACCEPTED_RISK = "accepted_risk"


class RemediationStatus(str, PyEnum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    FIXED = "fixed"
    PARTIALLY_FIXED = "partially_fixed"
    WONT_FIX = "wont_fix"
    DEFERRED = "deferred"


class RetestStatus(str, PyEnum):
    NOT_RETESTED = "not_retested"
    FIXED = "fixed"
    STILL_VULNERABLE = "still_vulnerable"
    PARTIALLY_FIXED = "partially_fixed"
    NOT_REPRODUCIBLE = "not_reproducible"


class EvidenceType(str, PyEnum):
    SCREENSHOT = "screenshot"
    HTTP_REQUEST = "http_request"
    HTTP_RESPONSE = "http_response"
    SCANNER_OUTPUT = "scanner_output"
    MANUAL_NOTE = "manual_note"
    RESPONSE_EXCERPT = "response_excerpt"


class CoverageStatus(str, PyEnum):
    TESTED = "tested"
    FINDING_DETECTED = "finding_detected"
    MANUAL_REVIEW_REQUIRED = "manual_review_required"
    NOT_ASSESSED = "not_assessed"
    NOT_APPLICABLE = "not_applicable"
    TEST_FAILED = "test_failed"


class ReportType(str, PyEnum):
    EXECUTIVE_SUMMARY = "executive_summary"
    FULL_TECHNICAL = "full_technical"


class ReportStatus(str, PyEnum):
    PENDING = "pending"
    GENERATING = "generating"
    COMPLETED = "completed"
    FAILED = "failed"


class EventSeverity(str, PyEnum):
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class AssetScopeStatus(str, PyEnum):
    IN_SCOPE = "in_scope"
    CANDIDATE = "candidate"
    PROMOTED = "promoted"
    OUT_OF_SCOPE = "out_of_scope"
    EXCLUDED = "excluded"
    REJECTED = "rejected"


class AssetScanStatus(str, PyEnum):
    NOT_SCANNED = "not_scanned"
    SCANNED = "scanned"
    PARTIAL = "partial"
    SKIPPED_CAP = "skipped_cap"
    SKIPPED_SCOPE = "skipped_scope"
    FAILED = "failed"


class PriorityTier(str, PyEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class Assessment(Base):
    __tablename__ = "assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    assessment_code: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    organization: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    environment: Mapped[str] = mapped_column(
        Enum(Environment), default=Environment.STAGING, nullable=False
    )
    status: Mapped[str] = mapped_column(
        Enum(AssessmentStatus), default=AssessmentStatus.PENDING, nullable=False
    )
    scan_profile: Mapped[str] = mapped_column(
        Enum(ScanProfile), default=ScanProfile.PASSIVE, nullable=False
    )
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    scope_snapshot: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    configuration_snapshot: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    owasp_standards: Mapped[list | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )

    # Relationships
    scope_entries: Mapped[list["ScopeEntry"]] = relationship(
        "ScopeEntry", back_populates="assessment", cascade="all, delete-orphan"
    )
    scan_jobs: Mapped[list["ScanJob"]] = relationship(
        "ScanJob", back_populates="assessment", cascade="all, delete-orphan"
    )
    findings: Mapped[list["Finding"]] = relationship(
        "Finding", back_populates="assessment", cascade="all, delete-orphan"
    )
    assets: Mapped[list["Asset"]] = relationship(
        "Asset", back_populates="assessment", cascade="all, delete-orphan"
    )
    endpoints: Mapped[list["Endpoint"]] = relationship(
        "Endpoint", back_populates="assessment", cascade="all, delete-orphan"
    )
    technologies: Mapped[list["Technology"]] = relationship(
        "Technology", back_populates="assessment", cascade="all, delete-orphan"
    )
    coverage_entries: Mapped[list["CoverageEntry"]] = relationship(
        "CoverageEntry", back_populates="assessment", cascade="all, delete-orphan"
    )
    reports: Mapped[list["Report"]] = relationship(
        "Report", back_populates="assessment", cascade="all, delete-orphan"
    )
    activity_logs: Mapped[list["ActivityLog"]] = relationship(
        "ActivityLog", back_populates="assessment", cascade="all, delete-orphan"
    )
    endpoint_technologies: Mapped[list["EndpointTechnology"]] = relationship(
        "EndpointTechnology", back_populates="assessment", cascade="all, delete-orphan"
    )


class ScopeEntry(Base):
    __tablename__ = "scope_entries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scope_type: Mapped[str] = mapped_column(Enum(ScopeType), nullable=False)
    scope_value: Mapped[str] = mapped_column(String(1024), nullable=False)
    is_allowed: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    assessment: Mapped["Assessment"] = relationship("Assessment", back_populates="scope_entries")


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    module_name: Mapped[str] = mapped_column(String(100), nullable=False)
    tool_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    status: Mapped[str] = mapped_column(
        Enum(JobStatus), default=JobStatus.PENDING, nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    output_reference: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    configuration_snapshot: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    assessment: Mapped["Assessment"] = relationship("Assessment", back_populates="scan_jobs")
    activity_logs: Mapped[list["ActivityLog"]] = relationship(
        "ActivityLog", back_populates="scan_job", cascade="all, delete-orphan"
    )


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        Index("ix_assets_assessment_scope", "assessment_id", "scope_status"),
        Index("ix_assets_assessment_canonical", "assessment_id", "canonical_key", unique=True),
        Index("ix_assets_parent_asset_id", "parent_asset_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_type: Mapped[str] = mapped_column(String(50), nullable=False)
    asset_value: Mapped[str] = mapped_column(String(1024), nullable=False)
    canonical_key: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    scheme: Mapped[str | None] = mapped_column(String(10), nullable=True)
    parent_asset_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    scope_status: Mapped[str] = mapped_column(
        String(32), default=AssetScopeStatus.CANDIDATE.value, nullable=False
    )
    scope_entry_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scope_entries.id", ondelete="SET NULL"), nullable=True
    )
    is_primary: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    reachable: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    webserver: Mapped[str | None] = mapped_column(String(255), nullable=True)
    resolved_ips: Mapped[list | None] = mapped_column(JSON, nullable=True)
    canonical_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    discovery_source: Mapped[str | None] = mapped_column(String(100), nullable=True)
    discovery_sources: Mapped[list | None] = mapped_column(JSON, nullable=True)
    confidence: Mapped[str | None] = mapped_column(String(20), nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    exposure_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    scan_status: Mapped[str] = mapped_column(
        String(32), default=AssetScanStatus.NOT_SCANNED.value, nullable=False
    )
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    promoted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    promoted_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    promotion_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    assessment: Mapped["Assessment"] = relationship("Assessment", back_populates="assets")
    endpoints: Mapped[list["Endpoint"]] = relationship("Endpoint", back_populates="asset")
    technologies: Mapped[list["Technology"]] = relationship("Technology", back_populates="asset")
    scope_entry: Mapped["ScopeEntry | None"] = relationship("ScopeEntry")


class Endpoint(Base):
    __tablename__ = "endpoints"
    __table_args__ = (
        Index("ix_endpoints_asset_id", "asset_id"),
        Index("ix_endpoints_assessment_priority", "assessment_id", "priority_score"),
        Index("ix_endpoints_assessment_category", "assessment_id", "endpoint_category"),
        Index("ix_endpoints_assessment_method_canonical", "assessment_id", "http_method", "canonical_url"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    canonical_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    path: Mapped[str] = mapped_column(String(2048), nullable=False)
    http_method: Mapped[str] = mapped_column(String(10), default="GET", nullable=False)
    parameters: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    parameter_metadata: Mapped[list | None] = mapped_column(JSON, nullable=True)
    content_type: Mapped[str | None] = mapped_column(String(255), nullable=True)
    authentication_required: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    auth_inference_source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    discovery_source: Mapped[str | None] = mapped_column(String(100), nullable=True)
    discovery_sources: Mapped[list | None] = mapped_column(JSON, nullable=True)
    discovered_from_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    endpoint_category: Mapped[str | None] = mapped_column(String(50), nullable=True)
    priority_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    priority_tier: Mapped[str] = mapped_column(
        String(16), default=PriorityTier.LOW.value, nullable=False
    )
    priority_reasons: Mapped[list | None] = mapped_column(JSON, nullable=True)
    is_api: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_form: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    has_params: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    assessment: Mapped["Assessment"] = relationship("Assessment", back_populates="endpoints")
    asset: Mapped["Asset | None"] = relationship("Asset", back_populates="endpoints")
    technology_links: Mapped[list["EndpointTechnology"]] = relationship(
        "EndpointTechnology", back_populates="endpoint", cascade="all, delete-orphan"
    )


class Technology(Base):
    __tablename__ = "technologies"
    __table_args__ = (
        Index("ix_technologies_asset_id", "asset_id"),
        Index("ix_technologies_assessment_asset_name", "assessment_id", "asset_id", "normalized_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    technology_name: Mapped[str] = mapped_column(String(255), nullable=False)
    normalized_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    category: Mapped[str | None] = mapped_column(String(100), nullable=True)
    version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    detection_source: Mapped[str | None] = mapped_column(String(100), nullable=True)
    detection_sources: Mapped[list | None] = mapped_column(JSON, nullable=True)
    confidence: Mapped[str | None] = mapped_column(String(20), nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    assessment: Mapped["Assessment"] = relationship("Assessment", back_populates="technologies")
    asset: Mapped["Asset | None"] = relationship("Asset", back_populates="technologies")
    endpoint_links: Mapped[list["EndpointTechnology"]] = relationship(
        "EndpointTechnology", back_populates="technology", cascade="all, delete-orphan"
    )


class EndpointTechnology(Base):
    """Optional M:N association linking endpoint-specific technology observations."""

    __tablename__ = "endpoint_technologies"

    endpoint_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("endpoints.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    technology_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("technologies.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    detection_source: Mapped[str | None] = mapped_column(String(100), nullable=True)
    confidence: Mapped[str | None] = mapped_column(String(20), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    assessment: Mapped["Assessment"] = relationship(
        "Assessment", back_populates="endpoint_technologies"
    )
    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="technology_links")
    technology: Mapped["Technology"] = relationship("Technology", back_populates="endpoint_links")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_code: Mapped[str] = mapped_column(String(50), nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    vulnerability_type: Mapped[str | None] = mapped_column(String(255), nullable=True)
    owasp_mappings: Mapped[list | None] = mapped_column(JSON, nullable=True)
    cwe_ids: Mapped[list | None] = mapped_column(JSON, nullable=True)
    cve_ids: Mapped[list | None] = mapped_column(JSON, nullable=True)
    severity: Mapped[str] = mapped_column(
        Enum(Severity), default=Severity.INFORMATIONAL, nullable=False
    )
    severity_rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    cvss_version: Mapped[str | None] = mapped_column(String(10), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(512), nullable=True)
    likelihood: Mapped[str | None] = mapped_column(String(50), nullable=True)
    confidence: Mapped[str | None] = mapped_column(String(50), nullable=True)
    validation_status: Mapped[str] = mapped_column(
        Enum(ValidationStatus), default=ValidationStatus.POTENTIAL, nullable=False
    )
    remediation_status: Mapped[str] = mapped_column(
        Enum(RemediationStatus), default=RemediationStatus.OPEN, nullable=False
    )
    retest_status: Mapped[str] = mapped_column(
        Enum(RetestStatus), default=RetestStatus.NOT_RETESTED, nullable=False
    )
    business_impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    technical_impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    root_cause: Mapped[str | None] = mapped_column(Text, nullable=True)
    affected_asset: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    affected_endpoint: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    affected_parameter: Mapped[str | None] = mapped_column(String(255), nullable=True)
    reproduction_steps: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation_guidance: Mapped[str | None] = mapped_column(Text, nullable=True)
    references: Mapped[list | None] = mapped_column(JSON, nullable=True)
    discovered_by: Mapped[str | None] = mapped_column(String(100), nullable=True)
    scanner_raw: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    validation_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewer: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )
    validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    assessment: Mapped["Assessment"] = relationship("Assessment", back_populates="findings")
    evidence_items: Mapped[list["Evidence"]] = relationship(
        "Evidence", back_populates="finding", cascade="all, delete-orphan"
    )
    remediation: Mapped["Remediation | None"] = relationship(
        "Remediation", back_populates="finding", uselist=False, cascade="all, delete-orphan"
    )


class Evidence(Base):
    __tablename__ = "evidence"

    source: Mapped[str | None] = mapped_column(String(32), nullable=True)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_type: Mapped[str] = mapped_column(Enum(EvidenceType), nullable=False)
    file_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    file_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    content: Mapped[str | None] = mapped_column(Text, nullable=True)
    sanitized: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    finding: Mapped["Finding"] = relationship("Finding", back_populates="evidence_items")


class Remediation(Base):
    __tablename__ = "remediations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    recommendation: Mapped[str | None] = mapped_column(Text, nullable=True)
    priority: Mapped[str | None] = mapped_column(String(50), nullable=True)
    responsible_team: Mapped[str | None] = mapped_column(String(255), nullable=True)
    target_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(
        Enum(RemediationStatus), default=RemediationStatus.OPEN, nullable=False
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )

    finding: Mapped["Finding"] = relationship("Finding", back_populates="remediation")


class CoverageEntry(Base):
    __tablename__ = "coverage_entries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    standard: Mapped[str] = mapped_column(String(100), nullable=False)
    standard_version: Mapped[str] = mapped_column(String(20), nullable=False)
    category_id: Mapped[str] = mapped_column(String(50), nullable=False)
    category_name: Mapped[str] = mapped_column(String(255), nullable=False)
    coverage_status: Mapped[str] = mapped_column(
        Enum(CoverageStatus), default=CoverageStatus.NOT_ASSESSED, nullable=False
    )
    testing_method: Mapped[str | None] = mapped_column(String(255), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )

    assessment: Mapped["Assessment"] = relationship("Assessment", back_populates="coverage_entries")


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    assessment_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    report_code: Mapped[str] = mapped_column(String(50), nullable=False)
    report_type: Mapped[str] = mapped_column(Enum(ReportType), nullable=False)
    report_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    file_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    file_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    generated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    generated_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(
        Enum(ReportStatus), default=ReportStatus.PENDING, nullable=False
    )
    metadata_: Mapped[dict | None] = mapped_column("metadata", JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    assessment: Mapped["Assessment"] = relationship("Assessment", back_populates="reports")


class ActivityLog(Base):
    __tablename__ = "activity_logs"
    __table_args__ = (Index("ix_activity_history", "assessment_id", "timestamp", "id"),)

    details: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    assessment_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("assessments.id", ondelete="CASCADE"), nullable=True, index=True
    )
    job_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(
        Enum(EventSeverity), default=EventSeverity.INFO, nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    assessment: Mapped["Assessment | None"] = relationship(
        "Assessment", back_populates="activity_logs"
    )
    scan_job: Mapped["ScanJob | None"] = relationship("ScanJob", back_populates="activity_logs")


class AppSettings(Base):
    """Key-value store for application settings."""
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(255), primary_key=True)
    value: Mapped[str | None] = mapped_column(Text, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )
