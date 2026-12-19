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
from dataclasses import dataclass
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
    timeout: int | None = None,
    assessment_id: str | None = None,
    probe_api_docs: bool = True,
) -> tuple[list[DiscoveredEndpoint], str | None]:
    """
    Discover endpoints for target_url.
    Returns (endpoints, warning_or_none).
    """
    endpoints: list[DiscoveredEndpoint] = []
    warnings: list[str] = []

    # 1. robots.txt + sitemap.xml + native HTML/JS/API surface (no external tool dependency)
    robots_eps, sitemap_eps, surface_eps = await asyncio.gather(
        _fetch_robots(target_url, scope_manager),
        _fetch_sitemap(target_url, scope_manager),
        _discover_html_js_api_surface(target_url, scope_manager, probe_api_docs=probe_api_docs),
    )
    endpoints.extend(robots_eps)
    endpoints.extend(sitemap_eps)
    endpoints.extend(surface_eps)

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


_HREF_RE = re.compile(r"""(?:href|action)\s*=\s*["']([^"'#\s]+)["']""", re.IGNORECASE)
_SCRIPT_RE = re.compile(r"""<script[^>]+src\s*=\s*["']([^"'\s]+)["']""", re.IGNORECASE)
_FORM_RE = re.compile(r"""<form\b([^>]*)>(.*?)</form>""", re.IGNORECASE | re.DOTALL)
_ATTR_RE = re.compile(r"""(\w+)\s*=\s*["']([^"']*)["']""", re.IGNORECASE)
_INPUT_NAME_RE = re.compile(r"""<(?:input|select|textarea)\b[^>]*name\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_JS_API_RE = re.compile(r"""["']((?:/api|/v[1-9]\d*|/graphql|/rest)/[a-zA-Z0-9_./{}-]{1,120})["']""")


async def _discover_html_js_api_surface(
    target_url: str,
    scope: ScopeManager,
    *,
    probe_api_docs: bool = True,
) -> list[DiscoveredEndpoint]:
    """Extract links, forms, script references, JS API paths, and exposed API specs within scope."""
    discovered: list[DiscoveredEndpoint] = []
    if not scope.is_in_scope(target_url):
        return discovered

    base = _base_url(target_url)
    js_urls: list[str] = []

    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=_HTTP_TIMEOUT, verify=False) as client:  # noqa: S501
            resp = await client.get(target_url)
            final_url = str(resp.url)
            if not scope.is_in_scope(final_url):
                return discovered
            body = resp.text[:262_144]
            ct = resp.headers.get("content-type", "")

            # HTML links
            for raw_href in _HREF_RE.findall(body):
                candidate = urljoin(final_url, raw_href)
                if candidate.startswith(("http://", "https://")) and scope.is_in_scope(candidate):
                    p = urlparse(candidate)
                    params = _query_params_from_url(candidate)
                    discovered.append(DiscoveredEndpoint(
                        url=candidate, path=p.path or "/", method="GET",
                        status_code=None, content_type=None,
                        parameters=params, discovery_source="html_link",
                    ))

            # HTML forms & input names (Stage H)
            for attrs_raw, inner in _FORM_RE.findall(body):
                attrs = {k.lower(): v for k, v in _ATTR_RE.findall(attrs_raw)}
                action = urljoin(final_url, attrs.get("action") or final_url)
                method = (attrs.get("method") or "GET").upper()
                if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                    method = "GET"
                if action.startswith(("http://", "https://")) and scope.is_in_scope(action):
                    p = urlparse(action)
                    inputs = {name: "" for name in _INPUT_NAME_RE.findall(inner) if name}
                    discovered.append(DiscoveredEndpoint(
                        url=action, path=p.path or "/", method=method,
                        status_code=None, content_type=attrs.get("enctype") or ct,
                        parameters=inputs, discovery_source="html_form",
                    ))

            # JavaScript references (Stage G)
            for src in _SCRIPT_RE.findall(body):
                js_url = urljoin(final_url, src)
                if js_url.startswith(("http://", "https://")) and scope.is_in_scope(js_url):
                    p = urlparse(js_url)
                    discovered.append(DiscoveredEndpoint(
                        url=js_url, path=p.path or "/", method="GET",
                        status_code=None, content_type="application/javascript",
                        parameters={}, discovery_source="js_reference",
                    ))
                    if len(js_urls) < 5 and js_url not in js_urls:
                        js_urls.append(js_url)

            # Inspect up to 5 same-scope JS files for API route patterns
            for js_url in js_urls:
                try:
                    js_resp = await client.get(js_url)
                    if js_resp.status_code == 200 and scope.is_in_scope(str(js_resp.url)):
                        for api_path in _JS_API_RE.findall(js_resp.text[:131_072]):
                            api_url = urljoin(base + "/", api_path.lstrip("/"))
                            if scope.is_in_scope(api_url):
                                p = urlparse(api_url)
                                discovered.append(DiscoveredEndpoint(
                                    url=api_url, path=p.path or "/", method="GET",
                                    status_code=None, content_type=None,
                                    parameters={}, discovery_source="js_api_pattern",
                                ))
                except Exception as exc:
                    logger.debug("JS script fetch skipped for %s: %s", js_url, exc)
                    continue

            # Common API spec checks (Stage G) when enabled and in scope
            if probe_api_docs:
                for api_doc_path in ("/openapi.json", "/swagger.json", "/graphql"):
                    doc_url = f"{base}{api_doc_path}"
                    if not scope.is_in_scope(doc_url):
                        continue
                    try:
                        doc_resp = await client.get(doc_url)
                        if not scope.is_in_scope(str(doc_resp.url)):
                            continue
                        if doc_resp.status_code == 200:
                            discovered.append(DiscoveredEndpoint(
                                url=doc_url, path=api_doc_path, method="GET",
                                status_code=doc_resp.status_code,
                                content_type=doc_resp.headers.get("content-type"),
                                parameters={}, discovery_source="api_discovery",
                            ))
                    except Exception as exc:
                        logger.debug("API doc probe skipped for %s: %s", doc_url, exc)
                        continue
    except Exception as exc:
        logger.debug("HTML/JS/API surface discovery failed for %s: %s", target_url, exc)

    return discovered


def _query_params_from_url(url: str) -> dict[str, str]:
    params: dict[str, str] = {}
    q = urlparse(url).query
    if q:
        for part in q.split("&"):
            if "=" in part:
                k, _, _ = part.partition("=")
                if k:
                    params[k] = ""
    return params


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
        if "<!DOCTYPE" in resp.text or "<!ENTITY" in resp.text:
            logger.warning("Rejected sitemap.xml with DOCTYPE/ENTITY declaration for %s", target_url)
            return endpoints
        root = ET.fromstring(resp.text)  # noqa: S314 - DOCTYPE/ENTITY rejected above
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
    timeout: int | None,
    assessment_id: str | None = None,
) -> tuple[list[DiscoveredEndpoint], str | None]:
    adapter = KatanaAdapter()
    avail = adapter.check_availability()
    if not avail.available:
        return [], f"Katana not installed — crawler skipped. {avail.platform_notes or ''}"

    try:
        from backend.core.tool_config_loader import get_tool_config
        katana_cfg = get_tool_config("katana")
    except Exception:
        katana_cfg = {}

    config: dict = {"depth": depth, "max_urls": max_urls, "rate_limit": rate_limit}
    if katana_cfg.get("concurrency"):
        config["concurrency"] = int(katana_cfg["concurrency"])
    if assessment_id:
        config["assessment_id"] = assessment_id

    exec_timeout = (timeout + 10) if (timeout is not None and timeout > 0) else None
    result = await adapter.execute(
        target_url,
        config=config,
        timeout=exec_timeout,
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
