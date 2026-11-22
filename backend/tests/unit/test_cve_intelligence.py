"""Unit tests for CVE intelligence modules (no network calls)."""

import pytest
from backend.modules.cve_intelligence.version_matcher import (
    match_cves_to_technology,
    _parse_version,
    _version_lte,
    CVEMatch,
)
from backend.modules.cve_intelligence.cisa_kev_client import is_known_exploited


class TestVersionParsing:
    def test_parse_simple(self):
        assert _parse_version("1.2.3") == (1, 2, 3)

    def test_parse_with_patch(self):
        assert _parse_version("2.4.57") == (2, 4, 57)

    def test_parse_with_suffix(self):
        v = _parse_version("1.0.0-beta")
        assert v[0] == 1

    def test_lte_equal(self):
        assert _version_lte("1.2.3", "1.2.3") is True

    def test_lte_less(self):
        assert _version_lte("1.2.2", "1.2.3") is True

    def test_lte_greater(self):
        assert _version_lte("2.0.0", "1.9.9") is False


class TestVersionMatcher:
    def _cves(self):
        return [
            {
                "id": "CVE-2024-0001",
                "description": "nginx buffer overflow in nginx 1.24",
                "severity": "HIGH",
                "cvss_score": 8.5,
                "cvss_vector": "",
                "published": "2024-01-01",
                "references": [],
            },
            {
                "id": "CVE-2024-0002",
                "description": "Apache HTTP Server path traversal",
                "severity": "CRITICAL",
                "cvss_score": 9.8,
                "cvss_vector": "",
                "published": "2024-02-01",
                "references": [],
            },
        ]

    def test_matches_tech_in_description(self):
        matches = match_cves_to_technology("nginx", "1.24.0", self._cves())
        ids = [m.cve_id for m in matches]
        assert "CVE-2024-0001" in ids

    def test_excludes_unrelated_tech(self):
        matches = match_cves_to_technology("nginx", "1.24.0", self._cves())
        ids = [m.cve_id for m in matches]
        assert "CVE-2024-0002" not in ids

    def test_confidence_always_low(self):
        matches = match_cves_to_technology("nginx", "1.24.0", self._cves())
        for m in matches:
            assert m.confidence == "low"

    def test_kev_flagged_sorted_first(self):
        def fake_kev(cve_id):
            return (cve_id == "CVE-2024-0001", {"cveID": cve_id} if cve_id == "CVE-2024-0001" else None)

        matches = match_cves_to_technology("nginx", "1.24.0", self._cves(), kev_lookup_fn=fake_kev)
        if matches:
            assert matches[0].is_known_exploited

    def test_empty_cve_list(self):
        matches = match_cves_to_technology("nginx", "1.24", [])
        assert matches == []

    def test_no_version_still_matches(self):
        matches = match_cves_to_technology("nginx", None, self._cves())
        assert any(m.cve_id == "CVE-2024-0001" for m in matches)


class TestCISAKEV:
    def test_unknown_cve_not_exploited(self):
        """CVE not in catalog → returns False (or False if catalog missing)."""
        exploited, entry = is_known_exploited("CVE-9999-99999")
        assert exploited is False

    def test_returns_tuple(self):
        result = is_known_exploited("CVE-2021-44228")
        assert isinstance(result, tuple)
        assert len(result) == 2
