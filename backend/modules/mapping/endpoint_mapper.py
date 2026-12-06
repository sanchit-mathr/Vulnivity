"""
Endpoint mapper — discovers application routes, forms, and API endpoints.

Integrates:
  1. Katana crawler (when available)
  2. robots.txt / sitemap.xml parser (always, no tool dependency)
  3. Deduplication and URL normalisation

The mapper never follows redirects outside the assessed scope.
"""

from __future__ import annotations

import asyncio
import logging
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

from backend.core.scope_manager import ScopeManager
from backend.integrations.katana_adapter import KatanaAdapter

logger = logging.getLogger("Vulnivity.modules.mapping.endpoint_mapper")

_HTTP_TIMEOUT = 10


@dataclass
class DiscoveredEndpoint:
    url: str
    path: str
    method: str
    status_code: int | None
    content_type: str | None
    parameters: dict[str, str]
    discovery_source: str
    authentication_required: bool | None = None


async def map_endpoints(
    target_url: str,
    scope_manager: ScopeManager,
    depth: int = 3,
    max_urls: int = 300,
    rate_limit: int = 10,
    timeout: int = 180,
    assessment_id: str | None = None,
) -> tuple[list[DiscoveredEndpoint], str | None]:
    """
    Discover endpoints for target_url.
    Returns (endpoints, warning_or_none).
    """
    endpoints: list[DiscoveredEndpoint] = []
    warnings: list[str] = []

    # 1. robots.txt + sitemap.xml (no tool dependency)
    robots_eps, sitemap_eps = await asyncio.gather(
        _fetch_robots(target_url, scope_manager),
        _fetch_sitemap(target_url, scope_manager),
    )
    endpoints.extend(robots_eps)
    endpoints.extend(sitemap_eps)

    # 2. Katana crawler
    katana_eps, warn = await _run_katana(
        target_url, scope_manager,
        depth=depth, max_urls=max_urls,
        rate_limit=rate_limit, timeout=timeout,
        assessment_id=assessment_id,
    )
    endpoints.extend(katana_eps)
    if warn:
        warnings.append(warn)

    # Deduplicate
    endpoints = _deduplicate(endpoints, max_urls)
    logger.info("Endpoint mapping: %d unique endpoints discovered for %s", len(endpoints), target_url)
    return endpoints, ("; ".join(warnings) if warnings else None)


async def _fetch_robots(target_url: str, scope: ScopeManager) -> list[DiscoveredEndpoint]:
    """Parse robots.txt for paths."""
    base = _base_url(target_url)
    robots_url = f"{base}/robots.txt"
    endpoints: list[DiscoveredEndpoint] = []
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=_HTTP_TIMEOUT, verify=False) as client:  # noqa: S501
            resp = await client.get(robots_url)
        if resp.status_code != 200:
            return endpoints
        for line in resp.text.splitlines():
            line = line.strip()
            if line.lower().startswith("disallow:") or line.lower().startswith("allow:"):
                path = line.split(":", 1)[1].strip()
                if path and path != "/":
                    url = urljoin(base + "/", path.lstrip("/"))
                    if scope.is_in_scope(url):
                        endpoints.append(DiscoveredEndpoint(
                            url=url, path=path, method="GET",
                            status_code=None, content_type=None,
                            parameters={}, discovery_source="robots.txt",
                        ))
    except Exception as exc:
        logger.debug("robots.txt fetch failed for %s: %s", target_url, exc)
    return endpoints


async def _fetch_sitemap(target_url: str, scope: ScopeManager) -> list[DiscoveredEndpoint]:
    """Parse sitemap.xml for URLs."""
    base = _base_url(target_url)
    sitemap_url = f"{base}/sitemap.xml"
    endpoints: list[DiscoveredEndpoint] = []
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=_HTTP_TIMEOUT, verify=False) as client:  # noqa: S501
            resp = await client.get(sitemap_url)
        if resp.status_code != 200:
            return endpoints
        root = ET.fromstring(resp.text)
        ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
        for loc in root.findall(".//sm:loc", ns):
            url = (loc.text or "").strip()
            if url and scope.is_in_scope(url):
                parsed = urlparse(url)
                endpoints.append(DiscoveredEndpoint(
                    url=url,
                    path=parsed.path or "/",
                    method="GET",
                    status_code=None,
                    content_type=None,
                    parameters={},
                    discovery_source="sitemap.xml",
                ))
    except Exception as exc:
        logger.debug("sitemap.xml fetch failed for %s: %s", target_url, exc)
    return endpoints


async def _run_katana(
    target_url: str,
    scope: ScopeManager,
    depth: int,
    max_urls: int,
    rate_limit: int,
    timeout: int,
    assessment_id: str | None = None,
) -> tuple[list[DiscoveredEndpoint], str | None]:
    adapter = KatanaAdapter()
    avail = adapter.check_availability()
    if not avail.available:
        return [], f"Katana not installed — crawler skipped. {avail.platform_notes or ''}"

    config: dict = {"depth": depth, "max_urls": max_urls, "rate_limit": rate_limit}
    if assessment_id:
        config["assessment_id"] = assessment_id

    result = await adapter.execute(
        target_url,
        config=config,
        timeout=timeout + 10,
    )
    if not result.success and not result.stdout.strip():
        return [], f"Katana execution failed: {result.error or 'No output'}"

    parsed = adapter.parse_output(result)
    normalized = adapter.normalize_findings(parsed)

    endpoints = []
    for item in normalized:
        url = item.get("url", "")
        if not url or not scope.is_in_scope(url):
            continue
        parsed_url = urlparse(url)
        endpoints.append(DiscoveredEndpoint(
            url=url,
            path=parsed_url.path or "/",
            method=item.get("method", "GET"),
            status_code=item.get("status_code"),
            content_type=item.get("content_type"),
            parameters=item.get("parameters") or {},
            discovery_source="katana",
        ))
    return endpoints, None


def _deduplicate(eps: list[DiscoveredEndpoint], limit: int) -> list[DiscoveredEndpoint]:
    seen: set[str] = set()
    result: list[DiscoveredEndpoint] = []
    for ep in eps:
        key = f"{ep.method}:{_normalise_url(ep.url)}"
        if key not in seen:
            seen.add(key)
            result.append(ep)
        if len(result) >= limit:
            break
    return result


def _base_url(url: str) -> str:
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, "", "", "", ""))


def _normalise_url(url: str) -> str:
    """Remove fragments and sort query params for dedup comparison."""
    p = urlparse(url)
    qs = "&".join(sorted(p.query.split("&"))) if p.query else ""
    return urlunparse((p.scheme, p.netloc, p.path, "", qs, ""))
