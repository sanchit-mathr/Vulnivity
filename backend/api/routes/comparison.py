"""
Assessment comparison endpoint.

GET /assessments/compare?a={id1}&b={id2}

Returns findings grouped into:
  - new:        in B but not in A  (new issues)
  - fixed:      in A but not in B  (resolved)
  - regressed:  severity increased between A and B
  - unchanged:  present in both, same severity
"""

import logging

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.database import get_db
from backend.database.models import Assessment, Finding

logger = logging.getLogger("Vulnivity.api.comparison")
router = APIRouter(tags=["Comparison"])

_SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
}


class FindingSummary(BaseModel):
    id: str
    finding_code: str
    title: str
    severity: str
    affected_endpoint: str | None
    validation_status: str


class ComparisonResponse(BaseModel):
    assessment_a: str
    assessment_b: str
    new: list[FindingSummary]
    fixed: list[FindingSummary]
    regressed: list[FindingSummary]
    unchanged: list[FindingSummary]


def _key(finding: Finding) -> str:
    """Deduplication key: title + affected endpoint."""
    return f"{finding.title.lower().strip()}|{(finding.affected_endpoint or '').lower().strip()}"


def _summarize(f: Finding) -> FindingSummary:
    return FindingSummary(
        id=f.id,
        finding_code=f.finding_code,
        title=f.title,
        severity=str(f.severity),
        affected_endpoint=f.affected_endpoint,
        validation_status=str(f.validation_status),
    )


@router.get("/assessments/compare", response_model=ComparisonResponse)
async def compare_assessments(
    a: str = Query(..., description="ID of the baseline (older) assessment"),
    b: str = Query(..., description="ID of the target (newer) assessment"),
    db: AsyncSession = Depends(get_db),
) -> ComparisonResponse:
    """
    Compare two assessments and diff their findings into new/fixed/regressed/unchanged.
    """
    # Verify both assessments exist
    for aid in (a, b):
        result = await db.execute(select(Assessment.id).where(Assessment.id == aid))
        if result.scalar_one_or_none() is None:
            raise HTTPException(status_code=404, detail=f"Assessment '{aid}' not found")

    # Fetch findings for each assessment
    a_findings_result = await db.execute(
        select(Finding).where(Finding.assessment_id == a)
    )
    b_findings_result = await db.execute(
        select(Finding).where(Finding.assessment_id == b)
    )

    a_findings = {_key(f): f for f in a_findings_result.scalars().all()}
    b_findings = {_key(f): f for f in b_findings_result.scalars().all()}

    new: list[FindingSummary] = []
    fixed: list[FindingSummary] = []
    regressed: list[FindingSummary] = []
    unchanged: list[FindingSummary] = []

    # In B but not A → new
    for key, f in b_findings.items():
        if key not in a_findings:
            new.append(_summarize(f))

    # In A but not B → fixed
    for key, f in a_findings.items():
        if key not in b_findings:
            fixed.append(_summarize(f))

    # In both → check severity change
    for key in a_findings.keys() & b_findings.keys():
        fa = a_findings[key]
        fb = b_findings[key]
        rank_a = _SEVERITY_RANK.get(str(fa.severity).lower(), 0)
        rank_b = _SEVERITY_RANK.get(str(fb.severity).lower(), 0)
        if rank_b > rank_a:
            regressed.append(_summarize(fb))
        else:
            unchanged.append(_summarize(fb))

    logger.info(
        "Comparison %s vs %s: new=%d fixed=%d regressed=%d unchanged=%d",
        a, b, len(new), len(fixed), len(regressed), len(unchanged),
    )

    return ComparisonResponse(
        assessment_a=a,
        assessment_b=b,
        new=new,
        fixed=fixed,
        regressed=regressed,
        unchanged=unchanged,
    )
