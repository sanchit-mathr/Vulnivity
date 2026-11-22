"""
CVE assessment module.

For each technology detected during the assessment, searches for applicable
CVEs and creates potential findings. All results require human validation.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from backend.modules.cve_intelligence.cisa_kev_client import is_known_exploited
from backend.modules.cve_intelligence.nvd_client import search_cves
from backend.modules.cve_intelligence.version_matcher import CVEMatch, match_cves_to_technology

logger = logging.getLogger("Vulnivity.modules.cve.assessment")


@dataclass
class CVEAssessmentResult:
    technology_name: str
    detected_version: str | None
    cves_checked: int
    matches: list[CVEMatch]
    source: str
    error: str | None = None


async def assess_technology_cves(
    tech_name: str,
    detected_version: str | None,
    max_cves: int = 20,
) -> CVEAssessmentResult:
    """
    Search for CVEs applicable to the detected technology.
    Returns a CVEAssessmentResult with potential matches.
    """
    # Build search keyword from technology name
    search_kw = tech_name.strip()
    if detected_version:
        # Try with version first for more specific results
        cves, source = await search_cves(
            f"{search_kw} {detected_version}", max_results=max_cves
        )
        if not cves:
            cves, source = await search_cves(search_kw, max_results=max_cves)
    else:
        cves, source = await search_cves(search_kw, max_results=max_cves)

    if not cves:
        return CVEAssessmentResult(
            technology_name=tech_name,
            detected_version=detected_version,
            cves_checked=0,
            matches=[],
            source=source,
        )

    matches = match_cves_to_technology(
        tech_name=tech_name,
        detected_version=detected_version,
        cve_records=cves,
        kev_lookup_fn=is_known_exploited,
    )

    logger.info(
        "CVE assessment: %s v%s → %d CVEs checked, %d potential matches",
        tech_name, detected_version or "unknown", len(cves), len(matches),
    )

    return CVEAssessmentResult(
        technology_name=tech_name,
        detected_version=detected_version,
        cves_checked=len(cves),
        matches=matches,
        source=source,
    )


async def assess_all_technologies(
    technologies: list[dict],
    max_cves_per_tech: int = 15,
) -> list[CVEAssessmentResult]:
    """
    Run CVE assessment for a list of technology dicts.
    Each dict should have 'technology_name' and optionally 'version'.
    """
    results = []
    for tech in technologies:
        name = tech.get("technology_name", "")
        version = tech.get("version")
        if not name:
            continue
        try:
            result = await assess_technology_cves(name, version, max_cves_per_tech)
            results.append(result)
        except Exception as exc:
            logger.warning("CVE assessment failed for %s: %s", name, exc)
            results.append(CVEAssessmentResult(
                technology_name=name,
                detected_version=version,
                cves_checked=0,
                matches=[],
                source="error",
                error=str(exc),
            ))
    return results
