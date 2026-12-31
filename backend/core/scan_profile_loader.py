"""
Scan profile loader.

Loads `config/scan_profiles.yaml` with PyYAML and exposes effective profile rules
(enabled modules, crawl depth, URL limits, rate limits, active scanning flag) to
the orchestrator and API layers.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

logger = logging.getLogger("Vulnivity.core.scan_profile_loader")

_PROFILES_PATH = Path(__file__).resolve().parent.parent.parent / "config" / "scan_profiles.yaml"

_FALLBACK_PROFILES: dict[str, dict[str, Any]] = {
    "passive": {
        "name": "Passive Assessment",
        "description": "Low-impact discovery and observation. No active probing.",
        "active_scanning": False,
        "allowed_modules": [
            "http_inspection",
            "security_headers",
            "cookie_analysis",
            "tls_assessment",
            "technology_detection",
            "limited_crawling",
            "zap_passive",
            "nuclei_passive",
        ],
        "rate_limit_rps": 5,
        "max_requests": 500,
        "max_duration_seconds": 0,
        "crawl_depth": 2,
        "max_urls": 100,
        "max_secondary_assets": 3,
        "max_crawl_depth_secondary": 1,
        "max_urls_per_secondary_asset": 25,
        "max_js_files_primary": 3,
        "max_js_files_secondary": 1,
        "max_secondary_asset_seconds": 60,
        "max_cve_technologies": 0,
        "nmap_enabled": False,
        "zap_active": False,
        "nuclei_tags": ["exposure", "misconfiguration", "tech", "info"],
        "cve_matching": False,
    },
    "standard": {
        "name": "Standard Assessment",
        "description": "Controlled automated security assessment with active test requests.",
        "active_scanning": True,
        "allowed_modules": [
            "passive",
            "controlled_crawling",
            "zap_active_selected",
            "nuclei_approved",
            "configuration_checks",
            "known_vulnerability_checks",
        ],
        "rate_limit_rps": 10,
        "max_requests": 2000,
        "max_duration_seconds": 0,
        "crawl_depth": 3,
        "max_urls": 300,
        "max_secondary_assets": 5,
        "max_crawl_depth_secondary": 2,
        "max_urls_per_secondary_asset": 75,
        "max_js_files_primary": 8,
        "max_js_files_secondary": 3,
        "max_secondary_asset_seconds": 120,
        "max_cve_technologies": 10,
        "nmap_enabled": True,
        "zap_active": True,
        "nuclei_tags": ["cve", "exposure", "misconfiguration", "takeover", "vulnerabilities"],
        "cve_matching": True,
    },
    "comprehensive": {
        "name": "Comprehensive Assessment",
        "description": "Expanded assessment. Requires explicit authorization for all active techniques.",
        "active_scanning": True,
        "allowed_modules": [
            "standard",
            "authenticated_assessment",
            "expanded_scan_rules",
            "api_testing",
            "additional_manual_workflows",
            "expanded_cve_intelligence",
        ],
        "rate_limit_rps": 10,
        "max_requests": 5000,
        "max_duration_seconds": 0,
        "crawl_depth": 4,
        "max_urls": 500,
        "max_secondary_assets": 10,
        "max_crawl_depth_secondary": 3,
        "max_urls_per_secondary_asset": 150,
        "max_js_files_primary": 12,
        "max_js_files_secondary": 3,
        "max_secondary_asset_seconds": 240,
        "max_cve_technologies": 20,
        "nmap_enabled": True,
        "zap_active": True,
        "nuclei_tags": ["cve", "exposure", "misconfiguration", "takeover", "vulnerabilities", "tech"],
        "cve_matching": True,
    },
}

_cached_profiles: dict[str, Any] | None = None


def load_scan_profiles(force_reload: bool = False) -> dict[str, Any]:
    """Load scan profiles from config/scan_profiles.yaml with cached fallback defaults."""
    global _cached_profiles
    if _cached_profiles is not None and not force_reload:
        return _cached_profiles

    profiles = {k: dict(v) for k, v in _FALLBACK_PROFILES.items()}
    disabled = [
        "destructive_testing",
        "denial_of_service",
        "brute_force",
        "unrestricted_exploitation",
        "automated_cve_exploitation",
    ]

    if _PROFILES_PATH.is_file():
        try:
            raw = yaml.safe_load(_PROFILES_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                yaml_profiles = raw.get("profiles") or {}
                for key, val in yaml_profiles.items():
                    if isinstance(val, dict):
                        merged = dict(profiles.get(key, {}))
                        merged.update(val)
                        profiles[key] = merged
                if isinstance(raw.get("disabled_checks"), list):
                    disabled = [str(item) for item in raw["disabled_checks"]]
        except Exception as exc:
            logger.warning("Could not load %s: %s — using fallback profiles", _PROFILES_PATH, exc)

    _cached_profiles = {"profiles": profiles, "disabled_checks": disabled}
    return _cached_profiles


def get_profile_config(profile_name: str) -> dict[str, Any]:
    """Return effective configuration dict for a scan profile name."""
    key = (profile_name or "passive").lower()
    data = load_scan_profiles()
    profiles = data["profiles"]
    if key not in profiles:
        logger.warning("Unknown scan profile '%s' — falling back to passive", profile_name)
        key = "passive"
    cfg = dict(profiles[key])
    # Expand inherited profile defaults (standard inherits passive behaviors, comprehensive inherits standard)
    defaults = _FALLBACK_PROFILES.get(key, _FALLBACK_PROFILES["passive"])
    for field_key, field_val in defaults.items():
        cfg.setdefault(field_key, field_val)
    cfg["profile_key"] = key
    cfg["disabled_checks"] = list(data["disabled_checks"])
    return cfg
