"""
Reconnaissance and mapping results API.

GET /assessments/{id}/assets       — discovered assets (hosts, subdomains, services)
GET /assessments/{id}/endpoints    — discovered endpoints/routes
GET /assessments/{id}/technologies — identified technologies
GET /assessments/{id}/coverage     — OWASP coverage entries (4b)
"""

import logging
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.database import get_db
from backend.database.models import Asset, CoverageEntry, Endpoint, Technology
from backend.database.repositories import AssessmentRepository

logger = logging.getLogger("Vulnivity.api.reconnaissance")
router = APIRouter(tags=["Reconnaissance"])


# ---------------------------------------------------------------------------
# Response schemas
# ---------------------------------------------------------------------------

class AssetResponse(BaseModel):
    id: str
    assessment_id: str
    asset_type: str
    asset_value: str
    discovery_source: str | None
    confidence: str | None
    evidence: str | None
    discovered_at: datetime
    model_config = {"from_attributes": True}


class EndpointResponse(BaseModel):
    id: str
    assessment_id: str
    url: str
    path: str
    http_method: str
    parameters: dict | None
    content_type: str | None
    authentication_required: bool | None
    discovery_source: str | None
    status_code: int | None
    discovered_at: datetime
    model_config = {"from_attributes": True}


class TechnologyResponse(BaseModel):
    id: str
    assessment_id: str
    technology_name: str
    version: str | None
    detection_source: str | None
    confidence: str | None
    evidence: str | None
    detected_at: datetime
    model_config = {"from_attributes": True}


class ReconSummaryResponse(BaseModel):
    assessment_id: str
    assets_total: int
    endpoints_total: int
    technologies_total: int
    asset_types: dict[str, int]
    top_technologies: list[str]


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@router.get("/assessments/{assessment_id}/assets", response_model=list[AssetResponse])
async def list_assets(
    assessment_id: str,
    asset_type: str | None = Query(default=None),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=200, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
) -> list[AssetResponse]:
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")

    q = select(Asset).where(Asset.assessment_id == assessment_id).order_by(Asset.discovered_at)
    if asset_type:
        q = q.where(Asset.asset_type == asset_type)
    q = q.offset(skip).limit(limit)
    result = await db.execute(q)
    return [AssetResponse.model_validate(a) for a in result.scalars().all()]


@router.get("/assessments/{assessment_id}/endpoints", response_model=list[EndpointResponse])
async def list_endpoints(
    assessment_id: str,
    method: str | None = Query(default=None),
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=500, ge=1, le=2000),
    db: AsyncSession = Depends(get_db),
) -> list[EndpointResponse]:
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")

    q = select(Endpoint).where(Endpoint.assessment_id == assessment_id).order_by(Endpoint.discovered_at)
    if method:
        q = q.where(Endpoint.http_method == method.upper())
    q = q.offset(skip).limit(limit)
    result = await db.execute(q)
    return [EndpointResponse.model_validate(e) for e in result.scalars().all()]


@router.get("/assessments/{assessment_id}/technologies", response_model=list[TechnologyResponse])
async def list_technologies(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> list[TechnologyResponse]:
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")

    result = await db.execute(
        select(Technology)
        .where(Technology.assessment_id == assessment_id)
        .order_by(Technology.detected_at)
    )
    return [TechnologyResponse.model_validate(t) for t in result.scalars().all()]


class CoverageEntryResponse(BaseModel):
    id: str
    assessment_id: str
    standard: str
    standard_version: str
    category_id: str
    category_name: str
    coverage_status: str
    testing_method: str | None
    notes: str | None
    updated_at: datetime
    model_config = {"from_attributes": True}


@router.get("/assessments/{assessment_id}/coverage", response_model=list[CoverageEntryResponse])
async def list_coverage(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> list[CoverageEntryResponse]:
    """4b: Return OWASP coverage entries for a completed assessment."""
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")

    result = await db.execute(
        select(CoverageEntry)
        .where(CoverageEntry.assessment_id == assessment_id)
        .order_by(CoverageEntry.standard, CoverageEntry.category_id)
    )
    return [CoverageEntryResponse.model_validate(e) for e in result.scalars().all()]


@router.get("/assessments/{assessment_id}/recon-summary", response_model=ReconSummaryResponse)
async def recon_summary(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> ReconSummaryResponse:
    from sqlalchemy import func
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")

    # Asset counts by type
    type_rows = await db.execute(
        select(Asset.asset_type, func.count(Asset.id))
        .where(Asset.assessment_id == assessment_id)
        .group_by(Asset.asset_type)
    )
    asset_types: dict[str, int] = {row[0]: row[1] for row in type_rows}
    assets_total = sum(asset_types.values())

    # Endpoint count
    ep_count = (await db.execute(
        select(func.count(Endpoint.id)).where(Endpoint.assessment_id == assessment_id)
    )).scalar_one()

    # Technology list
    tech_rows = await db.execute(
        select(Technology.technology_name)
        .where(Technology.assessment_id == assessment_id)
        .order_by(Technology.detected_at)
    )
    techs = [row[0] for row in tech_rows]

    return ReconSummaryResponse(
        assessment_id=assessment_id,
        assets_total=assets_total,
        endpoints_total=ep_count,
        technologies_total=len(techs),
        asset_types=asset_types,
        top_technologies=techs[:10],
    )
