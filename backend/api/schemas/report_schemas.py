"""Pydantic schemas for report API request and response models."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class ReportGenerateRequest(BaseModel):
    report_type: str = Field(
        "full_technical",
        description="'executive_summary' or 'full_technical'",
    )
    prepared_by: str = Field(
        "Hacktivity",
        min_length=1,
        max_length=255,
    )
    classification: str = Field(
        "CONFIDENTIAL",
        description="Classification label for the document footer",
    )


class ReportResponse(BaseModel):
    id: str
    assessment_id: str
    report_code: str
    report_type: str
    report_version: int
    file_path: str | None
    file_hash: str | None
    generated_at: datetime | None
    generated_by: str | None
    status: str
    metadata_: dict | None = None
    created_at: datetime

    model_config = {"from_attributes": True}


class ReportListResponse(BaseModel):
    items: list[ReportResponse]
    total: int
