"""
CVE intelligence API routes.

GET  /assessments/{id}/cve-summary    — CVE matches for all detected technologies
POST /cve/update-kev                  — trigger CISA KEV catalog update
GET  /cve/kev-status                  — CISA KEV catalog status
GET  /cve/search?q=...               — search NVD for a keyword
GET  /cve/{cve_id}/exploited         — check if a CVE is in CISA KEV
"""

import logging
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.database import get_db
from backend.database.models import Technology
from backend.database.repositories import AssessmentRepository
from backend.modules.cve_intelligence.cisa_kev_client import (
    get_exploited_cves_for_vendor,
    is_known_exploited,
    update_kev_catalog,
    _KEV_CACHE,
)
from backend.modules.cve_intelligence.nvd_client import search_cves
from backend.modules.cve_intelligence.cve_assessment import assess_all_technologies

logger = logging.getLogger("Vulnivity.api.cve")
router = APIRouter(tags=["CVE Intelligence"])


class CVERecord(BaseModel):
    id: str
    description: str
    severity: str
    cvss_score: float | None
    cvss_vector: str
    published: str
    references: list[str]


class CVESearchResponse(BaseModel):
    keyword: str
    source: str
    count: int
    cves: list[CVERecord]


class KEVStatusResponse(BaseModel):
    available: bool
    entry_count: int
    last_updated: str | None


class CVESummaryItem(BaseModel):
    technology_name: str
    detected_version: str | None
    cves_checked: int
    high_severity_count: int
    kev_count: int
    matches: list[dict]
    source: str


@router.get("/assessments/{assessment_id}/cve-summary")
async def get_cve_summary(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """
    Run CVE assessment for all technologies detected in this assessment.
    Results are potential findings — all require human validation.
    """
    repo = AssessmentRepository(db)
    if not await repo.get_by_id(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")

    result = await db.execute(
        select(Technology).where(Technology.assessment_id == assessment_id)
    )
    technologies = result.scalars().all()

    if not technologies:
        return {
            "assessment_id": assessment_id,
            "message": "No technologies detected — run a scan first",
            "results": [],
        }

    tech_dicts = [{"technology_name": t.technology_name, "version": t.version} for t in technologies]
    results = await assess_all_technologies(tech_dicts, max_cves_per_tech=15)

    summary = []
    for r in results:
        high_count = sum(
            1 for m in r.matches if m.cve_severity.upper() in ("CRITICAL", "HIGH")
        )
        kev_count = sum(1 for m in r.matches if m.is_known_exploited)
        summary.append({
            "technology_name": r.technology_name,
            "detected_version": r.detected_version,
            "cves_checked": r.cves_checked,
            "high_severity_count": high_count,
            "kev_count": kev_count,
            "source": r.source,
            "matches": [
                {
                    "cve_id": m.cve_id,
                    "severity": m.cve_severity,
                    "cvss_score": m.cvss_score,
                    "is_known_exploited": m.is_known_exploited,
                    "description": m.description[:200],
                    "confidence": m.confidence,
                    "notes": m.notes,
                }
                for m in r.matches[:10]  # Limit per tech
            ],
        })

    return {
        "assessment_id": assessment_id,
        "technologies_assessed": len(results),
        "total_cve_matches": sum(len(r.matches) for r in results),
        "disclaimer": (
            "These are potential matches based on detected technology names. "
            "Version matching is not proof of exploitability. "
            "All findings require human validation."
        ),
        "results": summary,
    }


@router.get("/cve/search", response_model=CVESearchResponse)
async def search_nvd(
    q: str = Query(min_length=2, max_length=200, description="Search keyword"),
) -> CVESearchResponse:
    """Search NVD for CVEs matching a keyword."""
    cves, source = await search_cves(q, max_results=20)
    return CVESearchResponse(
        keyword=q,
        source=source,
        count=len(cves),
        cves=[
            CVERecord(
                id=c["id"],
                description=c["description"],
                severity=c["severity"],
                cvss_score=c.get("cvss_score"),
                cvss_vector=c.get("cvss_vector", ""),
                published=c.get("published", ""),
                references=c.get("references", []),
            )
            for c in cves
        ],
    )


@router.post("/cve/update-kev")
async def trigger_kev_update() -> dict:
    """Manually trigger a CISA KEV catalog update."""
    count, source = await update_kev_catalog()
    return {
        "message": f"KEV catalog updated: {count} entries",
        "source": source,
        "entry_count": count,
    }


@router.get("/cve/kev-status", response_model=KEVStatusResponse)
async def kev_status() -> KEVStatusResponse:
    """Return the current state of the local CISA KEV cache."""
    if not _KEV_CACHE.exists():
        return KEVStatusResponse(available=False, entry_count=0, last_updated=None)
    from backend.modules.cve_intelligence.cisa_kev_client import _load_kev
    kev = _load_kev()
    mtime = datetime.fromtimestamp(_KEV_CACHE.stat().st_mtime).isoformat()
    return KEVStatusResponse(
        available=True,
        entry_count=len(kev) if kev else 0,
        last_updated=mtime,
    )


@router.get("/cve/{cve_id}/exploited")
async def check_exploited(cve_id: str) -> dict:
    """Check whether a specific CVE ID is in the CISA Known Exploited Vulnerabilities catalog."""
    exploited, entry = is_known_exploited(cve_id.upper())
    return {
        "cve_id": cve_id.upper(),
        "is_known_exploited": exploited,
        "kev_entry": entry,
    }
