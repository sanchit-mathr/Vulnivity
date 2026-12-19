"""Pydantic schemas for findings API."""

from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, Field, field_serializer, model_validator

from backend.api.display import display_location
from backend.core.review_context import review_context
from backend.database.models import (
    RemediationStatus,
    RetestStatus,
    Severity,
    ValidationStatus,
)


class FindingCreate(BaseModel):
    assessment_id: str
    title: Annotated[str, Field(min_length=1, max_length=512)]
    description: str | None = None
    vulnerability_type: str | None = None
    severity: Severity = Severity.INFORMATIONAL
    severity_rationale: str | None = Field(default=None, max_length=4000)
    confidence: str | None = None
    affected_asset: str | None = None
    affected_endpoint: str | None = None
    affected_parameter: str | None = None
    business_impact: str | None = None
    technical_impact: str | None = None
    root_cause: str | None = None
    reproduction_steps: str | None = None
    remediation_guidance: str | None = None
    owasp_mappings: list[str] | None = None
    cwe_ids: list[str] | None = None
    references: list[str] | None = None
    discovered_by: str | None = None
    cvss_version: str | None = None
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cvss_vector: str | None = None


class FindingUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=512)
    description: str | None = None
    severity: Severity | None = None
    severity_rationale: str | None = Field(default=None, max_length=4000)
    confidence: str | None = None
    validation_status: ValidationStatus | None = None
    remediation_status: RemediationStatus | None = None
    retest_status: RetestStatus | None = None
    business_impact: str | None = None
    technical_impact: str | None = None
    root_cause: str | None = None
    reproduction_steps: str | None = None
    remediation_guidance: str | None = None
    validation_notes: str | None = None
    reviewer: str | None = None
    cvss_version: str | None = None
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cvss_vector: str | None = None
    owasp_mappings: list[str] | None = None
    cwe_ids: list[str] | None = None
    references: list[str] | None = None


class FindingResponse(BaseModel):
    id: str
    assessment_id: str
    finding_code: str
    title: str
    description: str | None
    vulnerability_type: str | None
    severity: str
    severity_rationale: str | None
    cvss_version: str | None
    cvss_score: float | None
    cvss_vector: str | None
    confidence: str | None
    validation_status: str
    remediation_status: str
    retest_status: str
    business_impact: str | None
    technical_impact: str | None
    root_cause: str | None
    reproduction_steps: str | None
    remediation_guidance: str | None
    affected_asset: str | None
    affected_endpoint: str | None
    affected_parameter: str | None
    owasp_mappings: list[str] | None
    cwe_ids: list[str] | None
    cve_ids: list[str] | None
    references: list[str] | None
    discovered_by: str | None
    validation_notes: str | None
    reviewer: str | None
    # Unreviewed evidence may contain credentials. Keep it out of API responses.
    scanner_raw: dict | None
    created_at: datetime
    updated_at: datetime
    validated_at: datetime | None

    derived_fields: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def apply_review_context(self):
        for key, value in review_context(self).items():
            setattr(self, key, value)
            self.derived_fields.append(key)
        return self

    @field_serializer("affected_asset", "affected_endpoint")
    def location(self, value: str | None) -> str | None:
        return display_location(value)

    @field_serializer("scanner_raw")
    def hide_raw_evidence(self, _value) -> None:
        return None

    model_config = {"from_attributes": True}


class FindingListResponse(BaseModel):
    items: list[FindingResponse]
    total: int
    skip: int
    limit: int


class SeverityStats(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0
