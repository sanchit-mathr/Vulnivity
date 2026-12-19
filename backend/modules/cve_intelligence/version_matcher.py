"""
Version matching engine.

Given a detected technology and version, searches CVE records for
potentially applicable vulnerabilities.

IMPORTANT design rule:
  A version match is a LEAD, not proof of exploitation.
  - Vendors backport fixes without changing visible version numbers.
  - The component may be present but unreachable.
  - Additional evidence and human review are always required.

Output: potential findings that must go through the validation workflow.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field

logger = logging.getLogger("Vulnivity.modules.cve.version_matcher")


@dataclass
class CVEMatch:
    cve_id: str
    technology_name: str
    detected_version: str | None
    cve_severity: str
    cvss_score: float | None
    cvss_vector: str
    description: str
    is_known_exploited: bool
    kev_entry: dict | None
    published: str
    references: list[str] = field(default_factory=list)
    confidence: str = "low"   # Always low — version match only, not confirmed exploitability
    notes: str = ""


def _parse_version(v: str) -> tuple[int, ...]:
    """Parse a version string into a tuple of ints for comparison."""
    parts = re.split(r"[.\-_]", v)
    result = []
    for p in parts:
        m = re.match(r"(\d+)", p)
        if m:
            result.append(int(m.group(1)))
    return tuple(result)


def _version_lte(v1: str, v2: str) -> bool:
    """Return True if v1 <= v2.

    Attempts packaging.version.Version for semver-compatible strings first;
    falls back to integer-tuple comparison, then lexicographic comparison for
    non-numeric version strings.
    """
    try:
        from packaging.version import Version
        return Version(v1) <= Version(v2)
    except Exception as exc:
        logger.debug("Semver comparison fallback for %s <= %s: %s", v1, v2, exc)
    try:
        return _parse_version(v1) <= _parse_version(v2)
    except Exception:
        return v1.lower() <= v2.lower()


def match_cves_to_technology(
    tech_name: str,
    detected_version: str | None,
    cve_records: list[dict],
    kev_lookup_fn=None,
) -> list[CVEMatch]:
    """
    Given detected technology name/version and a list of CVE records (from NVD),
    return CVEMatch objects for CVEs that may be applicable.

    kev_lookup_fn: optional callable(cve_id) → (bool, dict|None)
    """
    matches: list[CVEMatch] = []

    for cve in cve_records:
        cve_id = cve.get("id", "")
        desc = cve.get("description", "").lower()
        severity = cve.get("severity", "UNKNOWN")
        cvss_score = cve.get("cvss_score")

        # Skip if the CVE description doesn't mention the technology at all
        tech_lower = tech_name.lower()
        if tech_lower not in desc and not any(
            word in desc for word in tech_lower.split()
        ):
            continue

        # KEV check
        is_exploited = False
        kev_entry = None
        if kev_lookup_fn:
            is_exploited, kev_entry = kev_lookup_fn(cve_id)

        notes = (
            "Version match only — requires human validation. "
            "Vendor may have backported the fix without changing the version number."
        )
        if is_exploited:
            notes += " ⚠ This CVE is in the CISA Known Exploited Vulnerabilities catalog."

        matches.append(CVEMatch(
            cve_id=cve_id,
            technology_name=tech_name,
            detected_version=detected_version,
            cve_severity=severity,
            cvss_score=cvss_score,
            cvss_vector=cve.get("cvss_vector", ""),
            description=cve.get("description", ""),
            is_known_exploited=is_exploited,
            kev_entry=kev_entry,
            published=cve.get("published", ""),
            references=cve.get("references", []),
            confidence="low",
            notes=notes,
        ))

    # Sort: KEV-flagged first, then by CVSS score descending
    matches.sort(
        key=lambda m: (not m.is_known_exploited, -(m.cvss_score or 0))
    )
    return matches
