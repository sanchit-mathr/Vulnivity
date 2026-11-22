"""
NVD CVE client — queries the National Vulnerability Database API v2.

Caches results locally so assessments can run offline after the first fetch.
Cache is per-CPE keyword, stored as gzipped JSON in data/cve_cache/.

API reference: https://nvd.nist.gov/developers/vulnerabilities

A version match is NOT confirmation of exploitation. The caller must
create a potential finding that requires human validation.
"""

from __future__ import annotations

import gzip
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from backend.config import settings

logger = logging.getLogger("Vulnivity.modules.cve.nvd")

_NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CACHE_DIR = settings.data_dir / "cve_cache"
_DEFAULT_TTL_HOURS = settings.cve_cache_ttl_hours


def _cache_path(keyword: str) -> Path:
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in keyword.lower())
    return _CACHE_DIR / f"{safe}.json.gz"


def _is_fresh(path: Path, ttl_hours: int) -> bool:
    if not path.exists():
        return False
    mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    return datetime.now(timezone.utc) - mtime < timedelta(hours=ttl_hours)


def _load_cache(path: Path) -> list[dict] | None:
    try:
        with gzip.open(path, "rt", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _save_cache(path: Path, data: list[dict]) -> None:
    _CACHE_DIR.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as f:
        json.dump(data, f)


async def search_cves(
    keyword: str,
    max_results: int = 20,
    ttl_hours: int = _DEFAULT_TTL_HOURS,
    api_key: str = "",
) -> tuple[list[dict], str]:
    """
    Search NVD for CVEs matching a keyword (product name, component, etc.).

    Returns (cve_list, source) where source is 'cache' or 'nvd_api'.
    cve_list items contain: id, description, severity, cvss_score, published, references.

    Never raises — returns empty list with error logged on failure.
    """
    cache_file = _cache_path(keyword)

    # Serve from cache if fresh
    if _is_fresh(cache_file, ttl_hours):
        cached = _load_cache(cache_file)
        if cached is not None:
            logger.debug("NVD cache hit for '%s' (%d CVEs)", keyword, len(cached))
            return cached, "cache"

    # Fetch from NVD API
    headers: dict[str, str] = {"User-Agent": "Vulnivity/0.3 (security assessment tool)"}
    if api_key:
        headers["apiKey"] = api_key
    elif settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key

    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(
                _NVD_BASE,
                params={
                    "keywordSearch": keyword,
                    "resultsPerPage": max_results,
                    "keywordExactMatch": "false",
                },
                headers=headers,
            )
        resp.raise_for_status()
        raw = resp.json()
    except Exception as exc:
        logger.warning("NVD API request failed for '%s': %s", keyword, exc)
        # Fall back to stale cache if available
        cached = _load_cache(cache_file)
        if cached is not None:
            logger.info("Using stale NVD cache for '%s'", keyword)
            return cached, "stale_cache"
        return [], "nvd_api_error"

    cves = _parse_nvd_response(raw)
    _save_cache(cache_file, cves)
    logger.info("NVD: fetched %d CVEs for '%s'", len(cves), keyword)
    return cves, "nvd_api"


def _parse_nvd_response(raw: dict) -> list[dict]:
    results = []
    for vuln in raw.get("vulnerabilities", []):
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "")
        descriptions = cve.get("descriptions", [])
        desc = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")

        # CVSS v3.1 preferred, fall back to v3.0, then v2
        metrics = cve.get("metrics", {})
        severity = "UNKNOWN"
        cvss_score: float | None = None
        cvss_vector = ""
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(metric_key, [])
            if metric_list:
                m = metric_list[0].get("cvssData", {})
                severity = m.get("baseSeverity", "UNKNOWN")
                cvss_score = m.get("baseScore")
                cvss_vector = m.get("vectorString", "")
                break

        refs = [
            r.get("url", "") for r in cve.get("references", [])[:5]
        ]

        results.append({
            "id": cve_id,
            "description": desc[:500],
            "severity": severity,
            "cvss_score": cvss_score,
            "cvss_vector": cvss_vector,
            "published": cve.get("published", ""),
            "last_modified": cve.get("lastModified", ""),
            "references": refs,
        })
    return results
