"""Pydantic schemas for assessment API request and response models."""

from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, Field, HttpUrl, field_validator

from backend.database.models import AssessmentStatus, Environment, ScanProfile


class ScopeEntryCreate(BaseModel):
    scope_type: str
    scope_value: Annotated[str, Field(min_length=1, max_length=1024)]
    is_allowed: bool = True
    description: str | None = None


class ScopeEntryResponse(ScopeEntryCreate):
    id: str
    assessment_id: str
    created_at: datetime

    model_config = {"from_attributes": True}


class AssessmentCreate(BaseModel):
    name: Annotated[str, Field(min_length=1, max_length=255)]
    organization: Annotated[str, Field(min_length=1, max_length=255)]
    target_url: Annotated[str, Field(min_length=1, max_length=2048)]
    environment: Environment = Environment.STAGING
    description: str | None = None
    scan_profile: ScanProfile = ScanProfile.PASSIVE
    authorization_confirmed: bool = False
    owasp_standards: list[str] = Field(default_factory=lambda: ["OWASP Top 10:2025"])
    scope_entries: list[ScopeEntryCreate] = Field(default_factory=list)

    @field_validator("target_url")
    @classmethod
    def validate_target_url(cls, v: str) -> str:
        v = v.strip()
        if not (v.startswith("http://") or v.startswith("https://")):
            raise ValueError("Target URL must start with http:// or https://")
        return v

    @field_validator("authorization_confirmed")
    @classmethod
    def must_confirm_authorization(cls, v: bool) -> bool:
        # Allow creation without confirmation so the form can save drafts,
        # but scanning will be blocked until this is True.
        return v


class AssessmentUpdate(BaseModel):
    name: Annotated[str, Field(min_length=1, max_length=255)] | None = None
    organization: str | None = None
    description: str | None = None
    environment: Environment | None = None
    scan_profile: ScanProfile | None = None
    authorization_confirmed: bool | None = None
    owasp_standards: list[str] | None = None


class AssessmentResponse(BaseModel):
    id: str
    assessment_code: str
    name: str
    organization: str
    description: str | None
    target_url: str
    environment: str
    status: str
    scan_profile: str
    authorization_confirmed: bool
    owasp_standards: list[str] | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    updated_at: datetime
    scope_entries: list[ScopeEntryResponse] = []

    model_config = {"from_attributes": True}


class AssessmentListResponse(BaseModel):
    items: list[AssessmentResponse]
    total: int
    skip: int
    limit: int


class AssessmentStats(BaseModel):
    total: int
    running: int
    completed: int
    failed: int
    pending: int
