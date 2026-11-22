"""
CISA Known Exploited Vulnerabilities (KEV) catalog client.

Downloads and caches the full CISA KEV catalog as a local JSON file.
Provides fast lookup by CVE ID.

Catalog source: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
API: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from backend.config import settings

logger = logging.getLogger("Vulnivity.modules.cve.cisa_kev")

_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_KEV_CACHE = settings.data_dir / "cve_cache" / "cisa_kev.json"
_TTL_HOURS = 24


def _is_fresh() -> bool:
    if not _KEV_CACHE.exists():
        return False
    mtime = datetime.fromtimestamp(_KEV_CACHE.stat().st_mtime, tz=timezone.utc)
    return datetime.now(timezone.utc) - mtime < timedelta(hours=_TTL_HOURS)


def _load_kev() -> dict[str, dict] | None:
    """Load KEV catalog as a dict keyed by CVE ID."""
    if not _KEV_CACHE.exists():
        return None
    try:
        with open(_KEV_CACHE) as f:
            data = json.load(f)
        return {v["cveID"]: v for v in data.get("vulnerabilities", [])}
    except Exception as exc:
        logger.warning("Failed to load KEV cache: %s", exc)
        return None


async def update_kev_catalog() -> tuple[int, str]:
    """
    Download the CISA KEV catalog and cache it locally.
    Returns (count, source) — source is 'api' or 'cache'.
    """
    if _is_fresh():
        kev = _load_kev()
        count = len(kev) if kev else 0
        return count, "cache"

    try:
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.get(_KEV_URL)
        resp.raise_for_status()
        data = resp.json()
        _KEV_CACHE.parent.mkdir(parents=True, exist_ok=True)
        with open(_KEV_CACHE, "w") as f:
            json.dump(data, f)
        count = len(data.get("vulnerabilities", []))
        logger.info("CISA KEV catalog updated: %d entries", count)
        return count, "api"
    except Exception as exc:
        logger.warning("Failed to update CISA KEV catalog: %s", exc)
        kev = _load_kev()
        return len(kev) if kev else 0, "cache_fallback"


def is_known_exploited(cve_id: str) -> tuple[bool, dict | None]:
    """
    Check if a CVE ID is in the CISA KEV catalog.
    Returns (is_exploited, kev_entry_or_none).
    """
    kev = _load_kev()
    if kev is None:
        return False, None
    entry = kev.get(cve_id)
    return entry is not None, entry


def get_exploited_cves_for_vendor(vendor_keyword: str) -> list[dict]:
    """Return KEV entries matching a vendor/product keyword."""
    kev = _load_kev()
    if not kev:
        return []
    kw = vendor_keyword.lower()
    return [
        v for v in kev.values()
        if kw in (v.get("vendorProject", "") + v.get("product", "")).lower()
    ]
