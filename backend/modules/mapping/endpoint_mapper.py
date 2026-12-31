"""
Endpoint mapper — discovers application routes, forms, and API endpoints.

Integrates:
  1. Katana crawler (when available)
  2. robots.txt / sitemap.xml parser (always, no tool dependency)
  3. Bounded HTML/JS/API surface discovery + OpenAPI/Swagger spec parsing
  4. Canonical URL deduplication with metadata merging

All native HTTP fetches enforce ScopeManager and TargetValidator hop-by-hop.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse, urlunparse

import httpx

from backend.core.attack_surface import (
    RequestBudget,
    canonical_endpoint_url,
    merge_string_list,
)
from backend.core.endpoint_prioritizer import build_parameter_metadata, infer_auth_boundary
from backend.core.safe_http import safe_get
from backend.core.scope_manager import ScopeManager
from backend.integrations.katana_adapter import KatanaAdapter

logger = logging.getLogger("Vulnivity.modules.mapping.endpoint_mapper")

_HTTP_TIMEOUT = 10
_MAX_OPENAPI_BYTES = 524_288  # 512 KB
_MAX_OPENAPI_OPS = 200
_ALLOWED_OPENAPI_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_OPENAPI_CANDIDATE_PATHS = ("/openapi.json", "/swagger.json", "/api/openapi.json", "/v2/api-docs", "/graphql")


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
    discovered_from_url: str | None = None
    parameter_metadata: list[dict[str, Any]] = field(default_factory=list)
    discovery_sources: list[str] = field(default_factory=list)
    auth_inference_source: str | None = None
    is_api: bool = False
    is_form: bool = False
    openapi_has_security: bool = False


async def map_endpoints(
    target_url: str,
    scope_manager: ScopeManager,
    depth: int = 3,
    max_urls: int = 300,
    rate_limit: int = 10,
    timeout: int | None = None,
    assessment_id: str | None = None,
    probe_api_docs: bool = True,
    max_js_files: int = 8,
    request_budget: RequestBudget | None = None,
) -> tuple[list[DiscoveredEndpoint], str | None]:
    """
    Discover endpoints for target_url.
    Returns (endpoints, warning_or_none).
    """
    endpoints: list[DiscoveredEndpoint] = []
    warnings: list[str] = []

    # 1. robots.txt + sitemap.xml + native HTML/JS/API surface (no external tool dependency)
    robots_eps, sitemap_eps, surface_eps = await asyncio.gather(
        _fetch_robots(target_url, scope_manager, request_budget=request_budget),
        _fetch_sitemap(target_url, scope_manager, request_budget=request_budget),
        _discover_html_js_api_surface(
            target_url,
            scope_manager,
            probe_api_docs=probe_api_docs,
            max_js_files=max_js_files,
            request_budget=request_budget,
        ),
    )
    endpoints.extend(robots_eps)
    endpoints.extend(sitemap_eps)
    endpoints.extend(surface_eps)

    # 2. Katana crawler
    katana_eps, warn = await _run_katana(
        target_url,
        scope_manager,
        depth=depth,
        max_urls=max_urls,
        rate_limit=rate_limit,
        timeout=timeout,
        assessment_id=assessment_id,
    )
    endpoints.extend(katana_eps)
    if warn:
        warnings.append(warn)

    # Deduplicate with canonical URL + provenance merge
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
    max_js_files: int = 8,
    request_budget: RequestBudget | None = None,
) -> list[DiscoveredEndpoint]:
    """Extract links, forms, script references, JS API paths, and bounded OpenAPI specs within scope."""
    discovered: list[DiscoveredEndpoint] = []
    if not scope.is_in_scope(target_url):
        return discovered

    base = _base_url(target_url)
    js_urls: list[str] = []
    js_limit = max(0, int(max_js_files))

    try:
        async with httpx.AsyncClient(follow_redirects=False, timeout=_HTTP_TIMEOUT, verify=False) as client:  # noqa: S501
            resp, _chain, err = await safe_get(
                target_url,
                scope_manager=scope,
                client=client,
                timeout=_HTTP_TIMEOUT,
                request_budget=request_budget,
            )
            if resp is None or (err and resp.status_code not in (200, 401, 403)):
                if err:
                    logger.debug("Surface fetch blocked/failed for %s: %s", target_url, err)
                return discovered

            final_url = str(resp.url)
            if not scope.is_in_scope(final_url):
                return discovered
            body = resp.text[:262_144]
            ct = resp.headers.get("content-type", "")
            auth_req, auth_src = infer_auth_boundary(
                resp.status_code,
                redirect_location=resp.headers.get("location"),
            )
            root_parsed = urlparse(final_url)
            root_params = _query_params_from_url(final_url)
            discovered.append(DiscoveredEndpoint(
                url=final_url,
                path=root_parsed.path or "/",
                method="GET",
                status_code=resp.status_code,
                content_type=ct or None,
                parameters=root_params,
                discovery_source="http_root",
                authentication_required=auth_req,
                auth_inference_source=auth_src,
                parameter_metadata=build_parameter_metadata(root_params, default_location="query"),
            ))

            # HTML links
            for raw_href in _HREF_RE.findall(body):
                candidate = urljoin(final_url, raw_href)
                if candidate.startswith(("http://", "https://")) and scope.is_in_scope(candidate):
                    p = urlparse(candidate)
                    params = _query_params_from_url(candidate)
                    discovered.append(DiscoveredEndpoint(
                        url=candidate,
                        path=p.path or "/",
                        method="GET",
                        status_code=None,
                        content_type=None,
                        parameters=params,
                        discovery_source="html_link",
                        discovered_from_url=final_url,
                        parameter_metadata=build_parameter_metadata(params, default_location="query"),
                    ))

            # HTML forms & input names (values are never read or stored)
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
                        url=action,
                        path=p.path or "/",
                        method=method,
                        status_code=None,
                        content_type=attrs.get("enctype") or ct or None,
                        parameters=inputs,
                        discovery_source="html_form",
                        discovered_from_url=final_url,
                        parameter_metadata=build_parameter_metadata(
                            inputs,
                            default_location="form" if method != "GET" else "query",
                        ),
                        is_form=True,
                    ))

            # JavaScript references
            for src in _SCRIPT_RE.findall(body):
                js_url = urljoin(final_url, src)
                if js_url.startswith(("http://", "https://")) and scope.is_in_scope(js_url):
                    p = urlparse(js_url)
                    discovered.append(DiscoveredEndpoint(
                        url=js_url,
                        path=p.path or "/",
                        method="GET",
                        status_code=None,
                        content_type="application/javascript",
                        parameters={},
                        discovery_source="js_reference",
                        discovered_from_url=final_url,
                    ))
                    if len(js_urls) < js_limit and js_url not in js_urls:
                        js_urls.append(js_url)

            # Inspect bounded same-scope JS files for API route patterns
            for js_url in js_urls:
                js_resp, _js_chain, js_err = await safe_get(
                    js_url,
                    scope_manager=scope,
                    client=client,
                    timeout=_HTTP_TIMEOUT,
                    request_budget=request_budget,
                )
                if js_resp is None or js_err:
                    continue
                if js_resp.status_code == 200 and scope.is_in_scope(str(js_resp.url)):
                    for api_path in _JS_API_RE.findall(js_resp.text[:131_072]):
                        api_url = urljoin(base + "/", api_path.lstrip("/"))
                        if scope.is_in_scope(api_url):
                            p = urlparse(api_url)
                            discovered.append(DiscoveredEndpoint(
                                url=api_url,
                                path=p.path or "/",
                                method="GET",
                                status_code=None,
                                content_type=None,
                                parameters={},
                                discovery_source="js_api_pattern",
                                discovered_from_url=js_url,
                                parameter_metadata=build_parameter_metadata([], path_template=p.path),
                                is_api=True,
                            ))

            # Bounded API spec discovery & OpenAPI/Swagger parsing (active profiles)
            if probe_api_docs:
                seen_specs: set[str] = set()
                for api_doc_path in _OPENAPI_CANDIDATE_PATHS:
                    doc_url = f"{base}{api_doc_path}"
                    if not scope.is_in_scope(doc_url):
                        continue
                    doc_resp, _doc_chain, doc_err = await safe_get(
                        doc_url,
                        scope_manager=scope,
                        client=client,
                        timeout=_HTTP_TIMEOUT,
                        max_bytes=_MAX_OPENAPI_BYTES,
                        request_budget=request_budget,
                    )
                    if doc_resp is None or doc_err:
                        continue
                    final_doc_url = str(doc_resp.url)
                    if not scope.is_in_scope(final_doc_url) or final_doc_url in seen_specs:
                        continue
                    if doc_resp.status_code == 200:
                        seen_specs.add(final_doc_url)
                        doc_ct = doc_resp.headers.get("content-type", "")
                        discovered.append(DiscoveredEndpoint(
                            url=doc_url,
                            path=api_doc_path,
                            method="GET",
                            status_code=doc_resp.status_code,
                            content_type=doc_ct or None,
                            parameters={},
                            discovery_source="api_discovery",
                            discovered_from_url=final_url,
                            is_api=True,
                        ))
                        if api_doc_path != "/graphql" and len(doc_resp.content) <= _MAX_OPENAPI_BYTES:
                            parsed_ops = parse_openapi_spec(
                                doc_resp.text,
                                base_url=base,
                                spec_url=doc_url,
                                scope_manager=scope,
                                content_type=doc_ct,
                            )
                            discovered.extend(parsed_ops)
    except Exception as exc:
        logger.debug("HTML/JS/API surface discovery failed for %s: %s", target_url, exc)

    return discovered


def parse_openapi_spec(
    raw_text: str,
    *,
    base_url: str,
    spec_url: str,
    scope_manager: ScopeManager,
    content_type: str | None = None,
    max_ops: int = _MAX_OPENAPI_OPS,
) -> list[DiscoveredEndpoint]:
    """
    Safely parse a bounded OpenAPI 3.x / Swagger 2.0 JSON document into DiscoveredEndpoint items.
    Never resolves external $ref links and never stores example parameter values.
    """
    if not raw_text or len(raw_text.encode("utf-8", errors="ignore")) > _MAX_OPENAPI_BYTES:
        return []
    if content_type and "json" not in content_type.lower() and not raw_text.lstrip().startswith("{"):
        return []
    try:
        doc = json.loads(raw_text)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(doc, dict):
        return []
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return []
    if not ("openapi" in doc or "swagger" in doc):
        return []

    global_security = bool(doc.get("security"))
    results: list[DiscoveredEndpoint] = []

    for raw_path, path_item in paths.items():
        if len(results) >= max_ops:
            break
        if not isinstance(raw_path, str) or not raw_path.startswith("/") or not isinstance(path_item, dict):
            continue
        raw_shared = path_item.get("parameters")
        shared_params: list[Any] = raw_shared if isinstance(raw_shared, list) else []

        for raw_method, op in path_item.items():
            if len(results) >= max_ops:
                break
            method = str(raw_method).upper()
            if method not in _ALLOWED_OPENAPI_METHODS or not isinstance(op, dict):
                continue

            full_url = urljoin(base_url.rstrip("/") + "/", raw_path.lstrip("/"))
            if not scope_manager.is_in_scope(full_url):
                continue

            raw_op_params = op.get("parameters")
            op_params: list[Any] = raw_op_params if isinstance(raw_op_params, list) else []
            param_names: dict[str, str] = {}
            param_meta_by_name: dict[str, dict[str, Any]] = {}

            for pdef in list(shared_params) + op_params:
                if not isinstance(pdef, dict) or "$ref" in pdef:
                    continue
                pname = str(pdef.get("name") or "").strip()
                ploc = str(pdef.get("in") or "query").strip().lower()
                if not pname:
                    continue
                param_names[pname] = ""
                existing = param_meta_by_name.get(pname)
                if existing is None:
                    param_meta_by_name[pname] = build_parameter_metadata([pname], default_location=ploc)[0]
                elif ploc not in existing["locations"]:
                    existing["locations"].append(ploc)
                    existing["locations"].sort()

            req_body = op.get("requestBody")
            if isinstance(req_body, dict) and "$ref" not in req_body:
                content_map = req_body.get("content")
                if isinstance(content_map, dict):
                    for media_obj in content_map.values():
                        schema = media_obj.get("schema") if isinstance(media_obj, dict) else None
                        props = schema.get("properties") if isinstance(schema, dict) else None
                        if isinstance(props, dict):
                            for prop_name in props:
                                pn = str(prop_name).strip()
                                if pn:
                                    param_names[pn] = ""
                                    if pn not in param_meta_by_name:
                                        param_meta_by_name[pn] = build_parameter_metadata([pn], default_location="body")[0]

            for pm in build_parameter_metadata([], path_template=raw_path):
                pn = pm["name"]
                param_names.setdefault(pn, "")
                if pn not in param_meta_by_name:
                    param_meta_by_name[pn] = pm

            op_security_field = op.get("security")
            if isinstance(op_security_field, list):
                has_security = len(op_security_field) > 0
            else:
                has_security = global_security

            auth_req, auth_src = infer_auth_boundary(None, openapi_has_security=has_security)
            results.append(DiscoveredEndpoint(
                url=full_url,
                path=raw_path,
                method=method,
                status_code=None,
                content_type="application/json",
                parameters=param_names,
                discovery_source="openapi",
                discovered_from_url=spec_url,
                parameter_metadata=[param_meta_by_name[k] for k in sorted(param_meta_by_name)],
                authentication_required=auth_req,
                auth_inference_source=auth_src,
                is_api=True,
                openapi_has_security=has_security,
            ))

    return results


def _query_params_from_url(url: str) -> dict[str, str]:
    params: dict[str, str] = {}
    q = urlparse(url).query
    if q:
        for k, _ in parse_qsl(q, keep_blank_values=True):
            if k:
                params[k] = ""
    return params


async def _fetch_robots(
    target_url: str,
    scope: ScopeManager,
    *,
    request_budget: RequestBudget | None = None,
) -> list[DiscoveredEndpoint]:
    """Parse robots.txt for paths using redirect-safe fetch."""
    base = _base_url(target_url)
    robots_url = f"{base}/robots.txt"
    endpoints: list[DiscoveredEndpoint] = []
    try:
        resp, _chain, err = await safe_get(
            robots_url,
            scope_manager=scope,
            timeout=_HTTP_TIMEOUT,
            request_budget=request_budget,
        )
        if resp is None or err or resp.status_code != 200:
            return endpoints
        for line in resp.text.splitlines():
            line = line.strip()
            if line.lower().startswith("disallow:") or line.lower().startswith("allow:"):
                path = line.split(":", 1)[1].strip()
                if path and path != "/":
                    url = urljoin(base + "/", path.lstrip("/"))
                    if scope.is_in_scope(url):
                        endpoints.append(DiscoveredEndpoint(
                            url=url,
                            path=path,
                            method="GET",
                            status_code=None,
                            content_type=None,
                            parameters={},
                            discovery_source="robots.txt",
                            discovered_from_url=robots_url,
                        ))
    except Exception as exc:
        logger.debug("robots.txt fetch failed for %s: %s", target_url, exc)
    return endpoints


async def _fetch_sitemap(
    target_url: str,
    scope: ScopeManager,
    *,
    request_budget: RequestBudget | None = None,
) -> list[DiscoveredEndpoint]:
    """Parse sitemap.xml for URLs using redirect-safe fetch and XML entity rejection."""
    base = _base_url(target_url)
    sitemap_url = f"{base}/sitemap.xml"
    endpoints: list[DiscoveredEndpoint] = []
    try:
        resp, _chain, err = await safe_get(
            sitemap_url,
            scope_manager=scope,
            timeout=_HTTP_TIMEOUT,
            request_budget=request_budget,
        )
        if resp is None or err or resp.status_code != 200:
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
                    parameters=_query_params_from_url(url),
                    discovery_source="sitemap.xml",
                    discovered_from_url=sitemap_url,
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

    config: dict[str, Any] = {"depth": depth, "max_urls": max_urls, "rate_limit": rate_limit}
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

    endpoints: list[DiscoveredEndpoint] = []
    for item in normalized:
        url = item.get("url", "")
        if not url or not scope.is_in_scope(url):
            continue
        parsed_url = urlparse(url)
        method = str(item.get("method", "GET")).upper()
        params = item.get("parameters") or {}
        status = item.get("status_code")
        auth_req, auth_src = infer_auth_boundary(status)
        endpoints.append(DiscoveredEndpoint(
            url=url,
            path=parsed_url.path or "/",
            method=method,
            status_code=status,
            content_type=item.get("content_type"),
            parameters={str(k): "" for k in params if k},
            discovery_source="katana",
            discovered_from_url=target_url,
            parameter_metadata=build_parameter_metadata(
                params,
                default_location="form" if method != "GET" else "query",
                path_template=parsed_url.path,
            ),
            authentication_required=auth_req,
            auth_inference_source=auth_src,
            is_form=method != "GET" and bool(params),
        ))
    return endpoints, None


def _deduplicate(eps: list[DiscoveredEndpoint], limit: int) -> list[DiscoveredEndpoint]:
    """Deduplicate by canonical (method, url) while merging sources and parameter metadata."""
    by_key: dict[str, DiscoveredEndpoint] = {}
    order: list[str] = []
    for ep in eps:
        canon, norm_path, _origin, _qkeys = canonical_endpoint_url(ep.url)
        method = (ep.method or "GET").upper()
        key = f"{method}:{canon}"
        sources = merge_string_list(ep.discovery_sources, ep.discovery_source)
        if key not in by_key:
            if limit > 0 and len(order) >= limit:
                continue
            ep.method = method
            ep.path = norm_path or ep.path or "/"
            ep.discovery_sources = sources
            if not ep.parameter_metadata and ep.parameters:
                ep.parameter_metadata = build_parameter_metadata(
                    ep.parameters,
                    default_location="form" if ep.is_form else "query",
                    path_template=ep.path,
                )
            by_key[key] = ep
            order.append(key)
        else:
            existing = by_key[key]
            existing.discovery_sources = merge_string_list(existing.discovery_sources, sources)
            existing.parameters = {**existing.parameters, **{k: "" for k in ep.parameters if k}}
            existing.parameter_metadata = build_parameter_metadata(
                ep.parameters,
                default_location="form" if ep.is_form else "query",
                existing_metadata=existing.parameter_metadata + list(ep.parameter_metadata or []),
                path_template=existing.path,
            )
            if existing.status_code is None and ep.status_code is not None:
                existing.status_code = ep.status_code
            if existing.content_type is None and ep.content_type is not None:
                existing.content_type = ep.content_type
            if existing.discovered_from_url is None and ep.discovered_from_url is not None:
                existing.discovered_from_url = ep.discovered_from_url
            if existing.authentication_required is None and ep.authentication_required is not None:
                existing.authentication_required = ep.authentication_required
                existing.auth_inference_source = ep.auth_inference_source
            existing.is_api = existing.is_api or ep.is_api
            existing.is_form = existing.is_form or ep.is_form
            existing.openapi_has_security = existing.openapi_has_security or ep.openapi_has_security
    return [by_key[k] for k in order]


def _base_url(url: str) -> str:
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, "", "", "", ""))
