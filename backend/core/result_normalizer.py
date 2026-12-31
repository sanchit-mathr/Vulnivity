"""
Result normalizer — canonical attack surface upsert & FK linking layer.

Converts reconnaissance, mapping, DNS, and technology detection structures into
connected Asset -> Endpoint <-> Technology ORM records in SQLite.

Rules:
- Every asset uses a canonical_key unique per assessment and returns the ORM row
  (never discards existing IDs needed for parent/child or FK linking).
- Technologies deduplicate per (assessment_id, asset_id, normalized_name) so
  identical stacks on different hosts/versions are preserved accurately.
- Endpoints deduplicate by (assessment_id, http_method, canonical_url) and merge
  provenance, parameter names/metadata (never values), and risk scores.
- Automated re-discovery never downgrades operator scope decisions
  (promoted, excluded, rejected).
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.attack_surface import (
    canonical_asset_identity,
    canonical_endpoint_url,
    canonical_http_origin,
    classify_asset_scope,
    compute_asset_exposure_score,
    infer_endpoint_technologies,
    merge_string_list,
    normalize_host,
    normalize_technology_name,
    upgrade_confidence,
)
from backend.core.endpoint_prioritizer import (
    build_parameter_metadata,
    infer_auth_boundary,
    prioritize_endpoint,
)
from backend.core.finding_normalizer import _sanitize_text
from backend.core.scope_manager import ScopeManager
from backend.database.models import (
    Asset,
    AssetScopeStatus,
    Endpoint,
    EndpointTechnology,
    Technology,
)
from backend.modules.mapping.endpoint_mapper import DiscoveredEndpoint
from backend.modules.reconnaissance.live_host_detection import LiveHostResult
from backend.modules.reconnaissance.network_discovery import NetworkService
from backend.modules.reconnaissance.subdomain_discovery import SubdomainCandidate
from backend.modules.reconnaissance.technology_detection import TechnologyDetection

logger = logging.getLogger("Vulnivity.core.result_normalizer")

_MAX_TECH_EVIDENCE_LEN = 2000


async def _find_asset_by_key_or_value(
    db: AsyncSession,
    assessment_id: str,
    canonical_key: str,
    raw_value: str,
) -> Asset | None:
    res = await db.execute(
        select(Asset).where(
            Asset.assessment_id == assessment_id,
            Asset.canonical_key == canonical_key,
        )
    )
    row = res.scalar_one_or_none()
    if row is not None:
        return row
    res = await db.execute(
        select(Asset).where(
            Asset.assessment_id == assessment_id,
            Asset.asset_value == raw_value,
        )
    )
    return res.scalar_one_or_none()


async def ensure_primary_asset(
    db: AsyncSession,
    assessment_id: str,
    target_url: str,
    *,
    scope_manager: ScopeManager | None = None,
) -> Asset:
    """Return or create the canonical primary http_service Asset for an assessment."""
    ckey, host, port, scheme, display_val = canonical_asset_identity("http_service", target_url)
    existing = await _find_asset_by_key_or_value(db, assessment_id, ckey, target_url)
    scope_status = (
        classify_asset_scope(
            "http_service",
            display_val,
            scope_manager,
            is_primary=True,
            existing_status=existing.scope_status if existing else None,
        )
        if scope_manager is not None
        else (existing.scope_status if existing else AssetScopeStatus.IN_SCOPE.value)
    )

    if existing is not None:
        existing.canonical_key = ckey
        existing.host = existing.host or host
        existing.port = existing.port if existing.port is not None else port
        existing.scheme = existing.scheme or scheme
        existing.is_primary = True
        existing.scope_status = scope_status
        existing.discovery_sources = merge_string_list(existing.discovery_sources, "target_url")
        existing.exposure_score = compute_asset_exposure_score(
            asset_type=existing.asset_type,
            host=existing.host,
            port=existing.port,
            scheme=existing.scheme,
            scope_status=existing.scope_status,
            reachable=existing.reachable,
            status_code=existing.status_code,
        )
        await db.flush()
        return existing

    asset = Asset(
        assessment_id=assessment_id,
        asset_type="http_service",
        asset_value=display_val,
        canonical_key=ckey,
        host=host,
        port=port,
        scheme=scheme,
        scope_status=scope_status,
        is_primary=True,
        discovery_source="target_url",
        discovery_sources=["target_url"],
        confidence="high",
        evidence="Primary assessment target",
        exposure_score=compute_asset_exposure_score(
            asset_type="http_service",
            host=host,
            port=port,
            scheme=scheme,
            scope_status=scope_status,
        ),
        discovered_at=datetime.now(UTC),
    )
    db.add(asset)
    await db.flush()
    return asset


async def upsert_live_host(
    db: AsyncSession,
    assessment_id: str,
    host_result: LiveHostResult,
    parent_asset_id: str | None = None,
    *,
    scope_manager: ScopeManager | None = None,
    is_primary: bool = False,
    resolved_ips: list[str] | None = None,
    canonical_name: str | None = None,
) -> tuple[Asset | None, bool]:
    """Upsert an HTTP service asset. Returns (Asset, created)."""
    if not host_result.reachable:
        return None, False

    ckey, host, port, scheme, display_val = canonical_asset_identity("http_service", host_result.url)
    existing = await _find_asset_by_key_or_value(db, assessment_id, ckey, host_result.url)
    scope_status = (
        classify_asset_scope(
            "http_service",
            display_val,
            scope_manager,
            is_primary=is_primary,
            existing_status=existing.scope_status if existing else None,
        )
        if scope_manager is not None
        else (existing.scope_status if existing else AssetScopeStatus.IN_SCOPE.value)
    )
    title_clean = _sanitize_text(host_result.title)[:512] if host_result.title else None
    evidence = (
        f"HTTP {host_result.status_code}"
        + (f" — {_sanitize_text(host_result.title)[:200]}" if host_result.title else "")
    )

    if existing is not None:
        existing.canonical_key = ckey
        existing.host = existing.host or host
        existing.port = existing.port if existing.port is not None else port
        existing.scheme = existing.scheme or scheme
        if parent_asset_id and not existing.parent_asset_id and parent_asset_id != existing.id:
            existing.parent_asset_id = parent_asset_id
        if is_primary:
            existing.is_primary = True
        existing.scope_status = scope_status
        existing.reachable = True
        if host_result.status_code is not None:
            existing.status_code = host_result.status_code
        if title_clean and not existing.title:
            existing.title = title_clean
        if host_result.webserver and not existing.webserver:
            existing.webserver = host_result.webserver[:255]
        if resolved_ips:
            existing.resolved_ips = merge_string_list(existing.resolved_ips, resolved_ips)
        if canonical_name and not existing.canonical_name:
            existing.canonical_name = canonical_name[:255]
        existing.discovery_sources = merge_string_list(
            existing.discovery_sources or ([existing.discovery_source] if existing.discovery_source else []),
            host_result.discovery_source,
        )
        existing.discovery_source = existing.discovery_source or host_result.discovery_source
        existing.confidence = upgrade_confidence(existing.confidence, "high")
        existing.evidence = existing.evidence or evidence
        existing.exposure_score = compute_asset_exposure_score(
            asset_type=existing.asset_type,
            host=existing.host,
            port=existing.port,
            scheme=existing.scheme,
            scope_status=existing.scope_status,
            reachable=existing.reachable,
            status_code=existing.status_code,
        )
        await db.flush()
        return existing, False

    asset = Asset(
        assessment_id=assessment_id,
        asset_type="http_service",
        asset_value=display_val,
        canonical_key=ckey,
        host=host,
        port=port,
        scheme=scheme,
        parent_asset_id=parent_asset_id,
        scope_status=scope_status,
        is_primary=is_primary,
        reachable=True,
        status_code=host_result.status_code,
        title=title_clean,
        webserver=host_result.webserver[:255] if host_result.webserver else None,
        resolved_ips=merge_string_list([], resolved_ips) or None,
        canonical_name=canonical_name[:255] if canonical_name else None,
        discovery_source=host_result.discovery_source,
        discovery_sources=[host_result.discovery_source] if host_result.discovery_source else [],
        confidence="high",
        evidence=evidence,
        exposure_score=compute_asset_exposure_score(
            asset_type="http_service",
            host=host,
            port=port,
            scheme=scheme,
            scope_status=scope_status,
            reachable=True,
            status_code=host_result.status_code,
        ),
        discovered_at=datetime.now(UTC),
    )
    db.add(asset)
    await db.flush()
    logger.debug("Persisted live host: %s", display_val)
    return asset, True


async def persist_live_host(
    db: AsyncSession,
    assessment_id: str,
    host_result: LiveHostResult,
    parent_asset_id: str | None = None,
    *,
    scope_manager: ScopeManager | None = None,
    is_primary: bool = False,
) -> Asset | None:
    """Persist or enrich an HTTP service asset, returning the canonical Asset row."""
    asset, _ = await upsert_live_host(
        db,
        assessment_id,
        host_result,
        parent_asset_id=parent_asset_id,
        scope_manager=scope_manager,
        is_primary=is_primary,
    )
    return asset


async def upsert_subdomain_candidate(
    db: AsyncSession,
    assessment_id: str,
    candidate: SubdomainCandidate,
    *,
    parent_asset_id: str | None = None,
    scope_manager: ScopeManager | None = None,
) -> tuple[Asset, bool]:
    """Upsert a subdomain asset with structured scope_status (never auto-adds to scope_entries)."""
    ckey, host, _, _, display_val = canonical_asset_identity("subdomain", candidate.hostname)
    existing = await _find_asset_by_key_or_value(db, assessment_id, ckey, candidate.hostname)

    if scope_manager is not None:
        scope_status = classify_asset_scope(
            "subdomain",
            display_val,
            scope_manager,
            existing_status=existing.scope_status if existing else None,
        )
    else:
        default_status = AssetScopeStatus.IN_SCOPE.value if candidate.in_scope else AssetScopeStatus.CANDIDATE.value
        scope_status = (
            existing.scope_status
            if existing and existing.scope_status in {
                AssetScopeStatus.PROMOTED.value,
                AssetScopeStatus.EXCLUDED.value,
                AssetScopeStatus.REJECTED.value,
            }
            else default_status
        )

    confidence = "high" if scope_status in (AssetScopeStatus.IN_SCOPE.value, AssetScopeStatus.PROMOTED.value) else "medium"
    evidence = f"Sources: {', '.join(candidate.sources[:5])} [{scope_status.upper()}]"

    if existing is not None:
        existing.canonical_key = ckey
        existing.host = existing.host or host
        if parent_asset_id and not existing.parent_asset_id and parent_asset_id != existing.id:
            existing.parent_asset_id = parent_asset_id
        existing.scope_status = scope_status
        if candidate.ip_addresses:
            existing.resolved_ips = merge_string_list(existing.resolved_ips, candidate.ip_addresses)
        existing.discovery_sources = merge_string_list(
            existing.discovery_sources or ([existing.discovery_source] if existing.discovery_source else []),
            candidate.discovery_source or "subfinder",
        )
        existing.confidence = upgrade_confidence(existing.confidence, confidence)
        existing.exposure_score = compute_asset_exposure_score(
            asset_type=existing.asset_type,
            host=existing.host,
            scope_status=existing.scope_status,
        )
        await db.flush()
        return existing, False

    asset = Asset(
        assessment_id=assessment_id,
        asset_type="subdomain",
        asset_value=display_val,
        canonical_key=ckey,
        host=host,
        parent_asset_id=parent_asset_id,
        scope_status=scope_status,
        resolved_ips=merge_string_list([], candidate.ip_addresses) or None,
        discovery_source=candidate.discovery_source or "subfinder",
        discovery_sources=[candidate.discovery_source or "subfinder"],
        confidence=confidence,
        evidence=evidence,
        exposure_score=compute_asset_exposure_score(
            asset_type="subdomain",
            host=host,
            scope_status=scope_status,
        ),
        discovered_at=datetime.now(UTC),
    )
    db.add(asset)
    await db.flush()
    return asset, True


async def persist_subdomain_candidate(
    db: AsyncSession,
    assessment_id: str,
    candidate: SubdomainCandidate,
    *,
    parent_asset_id: str | None = None,
    scope_manager: ScopeManager | None = None,
) -> Asset:
    """Persist or enrich a subdomain candidate, returning the canonical Asset row."""
    asset, _ = await upsert_subdomain_candidate(
        db,
        assessment_id,
        candidate,
        parent_asset_id=parent_asset_id,
        scope_manager=scope_manager,
    )
    return asset


async def upsert_network_service(
    db: AsyncSession,
    assessment_id: str,
    service: NetworkService,
    parent_asset_id: str | None = None,
    *,
    scope_manager: ScopeManager | None = None,
) -> tuple[Asset, bool]:
    """Upsert a network service (open port) asset."""
    raw_value = f"{service.ip}:{service.port}/{service.protocol}"
    ckey, host, port, proto, display_val = canonical_asset_identity("network_service", raw_value)
    existing = await _find_asset_by_key_or_value(db, assessment_id, ckey, raw_value)
    scope_status = (
        classify_asset_scope(
            "network_service",
            display_val,
            scope_manager,
            existing_status=existing.scope_status if existing else None,
        )
        if scope_manager is not None
        else (existing.scope_status if existing else AssetScopeStatus.IN_SCOPE.value)
    )
    evidence = _sanitize_text(f"{service.service} {service.product or ''} {service.version or ''}".strip())

    if existing is not None:
        existing.canonical_key = ckey
        existing.host = existing.host or host
        existing.port = existing.port if existing.port is not None else port
        existing.scheme = existing.scheme or proto
        if parent_asset_id and not existing.parent_asset_id and parent_asset_id != existing.id:
            existing.parent_asset_id = parent_asset_id
        existing.scope_status = scope_status
        existing.discovery_sources = merge_string_list(
            existing.discovery_sources or ([existing.discovery_source] if existing.discovery_source else []),
            service.discovery_source or "nmap",
        )
        existing.confidence = upgrade_confidence(existing.confidence, "high")
        if evidence and not existing.evidence:
            existing.evidence = evidence
        existing.exposure_score = compute_asset_exposure_score(
            asset_type="network_service",
            host=existing.host,
            port=existing.port,
            scheme=existing.scheme,
            scope_status=existing.scope_status,
        )
        await db.flush()
        return existing, False

    asset = Asset(
        assessment_id=assessment_id,
        asset_type="network_service",
        asset_value=display_val,
        canonical_key=ckey,
        host=host,
        port=port,
        scheme=proto,
        parent_asset_id=parent_asset_id,
        scope_status=scope_status,
        discovery_source=service.discovery_source or "nmap",
        discovery_sources=[service.discovery_source or "nmap"],
        confidence="high",
        evidence=evidence,
        exposure_score=compute_asset_exposure_score(
            asset_type="network_service",
            host=host,
            port=port,
            scheme=proto,
            scope_status=scope_status,
        ),
        discovered_at=datetime.now(UTC),
    )
    db.add(asset)
    await db.flush()
    return asset, True


async def persist_network_service(
    db: AsyncSession,
    assessment_id: str,
    service: NetworkService,
    parent_asset_id: str | None = None,
    *,
    scope_manager: ScopeManager | None = None,
) -> Asset:
    """Persist or enrich a network service asset, returning the canonical Asset row."""
    asset, _ = await upsert_network_service(
        db,
        assessment_id,
        service,
        parent_asset_id=parent_asset_id,
        scope_manager=scope_manager,
    )
    return asset


async def update_asset_dns_records(
    db: AsyncSession,
    assessment_id: str,
    hostname: str,
    *,
    ipv4: list[str] | None = None,
    ipv6: list[str] | None = None,
    canonical_name: str | None = None,
) -> int:
    """Persist DNS A/AAAA/CNAME results onto matching assets for an assessment."""
    norm_host = normalize_host(hostname)
    if not norm_host:
        return 0
    ips = merge_string_list(ipv4, ipv6)
    res = await db.execute(
        select(Asset).where(
            Asset.assessment_id == assessment_id,
            Asset.host == norm_host,
        )
    )
    rows = res.scalars().all()
    updated = 0
    for asset in rows:
        changed = False
        if ips:
            merged_ips = merge_string_list(asset.resolved_ips, ips)
            if merged_ips != (asset.resolved_ips or []):
                asset.resolved_ips = merged_ips
                changed = True
        if canonical_name and not asset.canonical_name:
            asset.canonical_name = canonical_name[:255]
            changed = True
        if changed:
            updated += 1
    if updated:
        await db.flush()
    return updated


async def upsert_technology(
    db: AsyncSession,
    assessment_id: str,
    detection: TechnologyDetection,
    asset_id: str | None = None,
) -> tuple[Technology, bool]:
    """
    Upsert a technology detection scoped per (assessment_id, asset_id, normalized_name).
    Preserves distinct versions/stacks across different assets.
    """
    norm_name = normalize_technology_name(detection.name)
    now = datetime.now(UTC)
    if asset_id is None:
        q = select(Technology).where(
            Technology.assessment_id == assessment_id,
            Technology.asset_id.is_(None),
            Technology.normalized_name == norm_name,
        )
    else:
        q = select(Technology).where(
            Technology.assessment_id == assessment_id,
            Technology.asset_id == asset_id,
            Technology.normalized_name == norm_name,
        )
    existing = (await db.execute(q)).scalar_one_or_none()
    if existing is None and asset_id is None:
        existing = (
            await db.execute(
                select(Technology).where(
                    Technology.assessment_id == assessment_id,
                    Technology.asset_id.is_(None),
                    Technology.technology_name == detection.name,
                )
            )
        ).scalar_one_or_none()

    clean_evidence = _sanitize_text(detection.evidence)[:500] if detection.evidence else ""
    category = detection.category if detection.category and detection.category != "Unknown" else None

    if existing is not None:
        existing.normalized_name = norm_name
        existing.detection_sources = merge_string_list(
            existing.detection_sources or ([existing.detection_source] if existing.detection_source else []),
            detection.detection_source,
        )
        existing.confidence = upgrade_confidence(existing.confidence, detection.confidence)
        if detection.version and not existing.version:
            existing.version = detection.version[:100]
        if category and (not existing.category or existing.category == "Unknown"):
            existing.category = category[:100]
        if clean_evidence and clean_evidence not in (existing.evidence or ""):
            combined = f"{existing.evidence} | {clean_evidence}" if existing.evidence else clean_evidence
            existing.evidence = combined[:_MAX_TECH_EVIDENCE_LEN]
        existing.last_seen_at = now
        await db.flush()
        return existing, False

    tech = Technology(
        assessment_id=assessment_id,
        asset_id=asset_id,
        technology_name=detection.name[:255],
        normalized_name=norm_name[:255],
        category=(category or detection.category or "Unknown")[:100],
        version=detection.version[:100] if detection.version else None,
        detection_source=detection.detection_source,
        detection_sources=[detection.detection_source] if detection.detection_source else [],
        confidence=detection.confidence,
        evidence=clean_evidence or None,
        detected_at=now,
        last_seen_at=now,
    )
    db.add(tech)
    await db.flush()
    return tech, True


async def persist_technology(
    db: AsyncSession,
    assessment_id: str,
    detection: TechnologyDetection,
    asset_id: str | None = None,
) -> Technology:
    """Persist or merge a technology detection, returning the canonical Technology row."""
    tech, _ = await upsert_technology(db, assessment_id, detection, asset_id=asset_id)
    return tech


async def link_endpoint_technology(
    db: AsyncSession,
    assessment_id: str,
    endpoint_id: str,
    technology_id: str,
    *,
    detection_source: str | None = None,
    confidence: str | None = None,
) -> EndpointTechnology:
    """Create or preserve an M:N link between an Endpoint and a Technology."""
    existing = (
        await db.execute(
            select(EndpointTechnology).where(
                EndpointTechnology.endpoint_id == endpoint_id,
                EndpointTechnology.technology_id == technology_id,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing
    link = EndpointTechnology(
        assessment_id=assessment_id,
        endpoint_id=endpoint_id,
        technology_id=technology_id,
        detection_source=detection_source,
        confidence=confidence,
        created_at=datetime.now(UTC),
    )
    db.add(link)
    await db.flush()
    return link


async def _resolve_asset_for_endpoint(
    db: AsyncSession,
    assessment_id: str,
    url: str,
) -> Asset | None:
    origin_info = canonical_http_origin(url)
    if origin_info is None:
        return None
    _, _, _, origin = origin_info
    ckey = f"http_service:{origin}"
    return (
        await db.execute(
            select(Asset).where(
                Asset.assessment_id == assessment_id,
                Asset.canonical_key == ckey,
            )
        )
    ).scalar_one_or_none()


async def upsert_endpoint(
    db: AsyncSession,
    assessment_id: str,
    ep: DiscoveredEndpoint,
    asset_id: str | None = None,
    *,
    asset_exposure_score: int = 0,
    is_primary_asset: bool = True,
) -> tuple[Endpoint, bool]:
    """
    Upsert a discovered endpoint, merge provenance & parameter metadata (keys only),
    compute deterministic priority score, and attach endpoint-specific technology links.
    """
    canonical_url, norm_path, _origin, qkeys = canonical_endpoint_url(ep.url)
    method = (ep.method or "GET").upper()
    now = datetime.now(UTC)

    resolved_asset: Asset | None = None
    if asset_id is not None:
        resolved_asset = await db.get(Asset, asset_id)
    else:
        resolved_asset = await _resolve_asset_for_endpoint(db, assessment_id, ep.url)
        if resolved_asset is not None:
            asset_id = resolved_asset.id

    if resolved_asset is not None:
        asset_exposure_score = int(resolved_asset.exposure_score or 0)
        is_primary_asset = bool(resolved_asset.is_primary)

    existing = (
        await db.execute(
            select(Endpoint).where(
                Endpoint.assessment_id == assessment_id,
                Endpoint.http_method == method,
                Endpoint.canonical_url == canonical_url,
            )
        )
    ).scalar_one_or_none()
    if existing is None:
        existing = (
            await db.execute(
                select(Endpoint).where(
                    Endpoint.assessment_id == assessment_id,
                    Endpoint.http_method == method,
                    Endpoint.url == ep.url,
                )
            )
        ).scalar_one_or_none()

    incoming_sources = merge_string_list(ep.discovery_sources, ep.discovery_source)
    param_keys_dict = {str(k): "" for k in list(ep.parameters or {}) + qkeys if k}
    incoming_meta = build_parameter_metadata(
        param_keys_dict,
        default_location="form" if ep.is_form else "query",
        existing_metadata=list(ep.parameter_metadata or []),
        path_template=norm_path or ep.path,
    )

    if existing is not None:
        existing.canonical_url = canonical_url
        if asset_id and not existing.asset_id:
            existing.asset_id = asset_id
        merged_sources = merge_string_list(
            existing.discovery_sources or ([existing.discovery_source] if existing.discovery_source else []),
            incoming_sources,
        )
        existing.discovery_sources = merged_sources
        existing.parameters = {**{k: "" for k in (existing.parameters or {})}, **param_keys_dict} or None
        existing.parameter_metadata = build_parameter_metadata(
            param_keys_dict,
            default_location="form" if ep.is_form else "query",
            existing_metadata=list(existing.parameter_metadata or []) + incoming_meta,
            path_template=norm_path or existing.path,
        )
        if existing.status_code is None and ep.status_code is not None:
            existing.status_code = ep.status_code
        if existing.content_type is None and ep.content_type is not None:
            existing.content_type = ep.content_type[:255]
        if existing.discovered_from_url is None and ep.discovered_from_url is not None:
            existing.discovered_from_url = ep.discovered_from_url[:2048]
        auth_req, auth_src = infer_auth_boundary(
            ep.status_code,
            openapi_has_security=ep.openapi_has_security,
            existing_required=existing.authentication_required
            if existing.authentication_required is not None
            else ep.authentication_required,
            existing_source=existing.auth_inference_source or ep.auth_inference_source,
        )
        existing.authentication_required = auth_req
        existing.auth_inference_source = auth_src
        assessed = prioritize_endpoint(
            method=method,
            path=norm_path or existing.path,
            parameter_metadata=existing.parameter_metadata,
            discovery_sources=merged_sources,
            status_code=existing.status_code,
            asset_exposure_score=asset_exposure_score,
            is_primary_asset=is_primary_asset,
            authentication_required=existing.authentication_required,
            auth_inference_source=existing.auth_inference_source,
            is_form_hint=bool(existing.is_form or ep.is_form),
            is_api_hint=bool(existing.is_api or ep.is_api),
        )
        existing.endpoint_category = assessed.endpoint_category
        existing.priority_score = assessed.priority_score
        existing.priority_tier = assessed.priority_tier
        existing.priority_reasons = assessed.priority_reasons
        existing.is_api = assessed.is_api
        existing.is_form = assessed.is_form
        existing.has_params = assessed.has_params
        existing.last_seen_at = now
        await db.flush()
        target_ep = existing
        created = False
    else:
        auth_req, auth_src = infer_auth_boundary(
            ep.status_code,
            openapi_has_security=ep.openapi_has_security,
            existing_required=ep.authentication_required,
            existing_source=ep.auth_inference_source,
        )
        assessed = prioritize_endpoint(
            method=method,
            path=norm_path or ep.path,
            parameter_metadata=incoming_meta,
            discovery_sources=incoming_sources,
            status_code=ep.status_code,
            asset_exposure_score=asset_exposure_score,
            is_primary_asset=is_primary_asset,
            authentication_required=auth_req,
            auth_inference_source=auth_src,
            is_form_hint=ep.is_form,
            is_api_hint=ep.is_api,
        )
        target_ep = Endpoint(
            assessment_id=assessment_id,
            asset_id=asset_id,
            url=ep.url[:2048],
            canonical_url=canonical_url[:2048],
            path=(norm_path or ep.path or "/")[:2048],
            http_method=method,
            parameters=param_keys_dict or None,
            parameter_metadata=assessed.parameter_metadata,
            content_type=ep.content_type[:255] if ep.content_type else None,
            authentication_required=assessed.authentication_required,
            auth_inference_source=assessed.auth_inference_source,
            discovery_source=ep.discovery_source,
            discovery_sources=incoming_sources,
            discovered_from_url=ep.discovered_from_url[:2048] if ep.discovered_from_url else None,
            endpoint_category=assessed.endpoint_category,
            priority_score=assessed.priority_score,
            priority_tier=assessed.priority_tier,
            priority_reasons=assessed.priority_reasons,
            is_api=assessed.is_api,
            is_form=assessed.is_form,
            has_params=assessed.has_params,
            status_code=ep.status_code,
            discovered_at=now,
            last_seen_at=now,
        )
        db.add(target_ep)
        await db.flush()
        created = True

    for hint in infer_endpoint_technologies(
        target_ep.path,
        target_ep.url,
        content_type=target_ep.content_type,
        discovery_source=ep.discovery_source,
    ):
        det = TechnologyDetection(
            name=hint["name"],
            category=hint["category"],
            version=None,
            confidence=hint["confidence"],
            evidence=hint["evidence"],
            detection_source=hint["detection_source"],
        )
        tech_row, _ = await upsert_technology(db, assessment_id, det, asset_id=target_ep.asset_id)
        await link_endpoint_technology(
            db,
            assessment_id,
            target_ep.id,
            tech_row.id,
            detection_source=hint["detection_source"],
            confidence=hint["confidence"],
        )

    return target_ep, created


async def persist_endpoint(
    db: AsyncSession,
    assessment_id: str,
    ep: DiscoveredEndpoint,
    asset_id: str | None = None,
) -> Endpoint:
    """Persist or merge an endpoint, returning the canonical Endpoint row."""
    endpoint, _ = await upsert_endpoint(db, assessment_id, ep, asset_id=asset_id)
    return endpoint


async def recalculate_asset_exposure_scores(db: AsyncSession, assessment_id: str) -> int:
    """Recompute exposure_score across all assets, including linked network port counts."""
    assets = (
        await db.execute(select(Asset).where(Asset.assessment_id == assessment_id))
    ).scalars().all()

    net_ports_by_ip: dict[str, int] = {}
    for a in assets:
        if a.asset_type == "network_service" and a.host:
            net_ports_by_ip[a.host] = net_ports_by_ip.get(a.host, 0) + 1

    updated = 0
    for a in assets:
        linked_ports = 0
        for ip in a.resolved_ips or []:
            linked_ports += net_ports_by_ip.get(str(ip), 0)
        if not linked_ports and a.host:
            linked_ports = net_ports_by_ip.get(a.host, 0)
        new_score = compute_asset_exposure_score(
            asset_type=a.asset_type,
            host=a.host,
            port=a.port,
            scheme=a.scheme,
            scope_status=a.scope_status,
            reachable=a.reachable,
            status_code=a.status_code,
            linked_network_ports=linked_ports if a.asset_type != "network_service" else 0,
        )
        if new_score != a.exposure_score:
            a.exposure_score = new_score
            updated += 1
    if updated:
        await db.flush()
    return updated


async def reprioritize_assessment_endpoints(db: AsyncSession, assessment_id: str) -> dict[str, Any]:
    """Pure-DB deterministic recalculation of asset exposure and endpoint priorities."""
    assets_updated = await recalculate_asset_exposure_scores(db, assessment_id)
    assets_by_id = {
        a.id: a
        for a in (await db.execute(select(Asset).where(Asset.assessment_id == assessment_id))).scalars().all()
    }
    endpoints = (
        await db.execute(select(Endpoint).where(Endpoint.assessment_id == assessment_id))
    ).scalars().all()

    tier_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for ep in endpoints:
        asset = assets_by_id.get(ep.asset_id) if ep.asset_id else None
        pmeta = build_parameter_metadata(
            ep.parameters or {},
            default_location="form" if ep.is_form else "query",
            existing_metadata=list(ep.parameter_metadata or []),
            path_template=ep.path,
        )
        sources = merge_string_list(
            ep.discovery_sources or ([ep.discovery_source] if ep.discovery_source else []),
            None,
        )
        assessed = prioritize_endpoint(
            method=ep.http_method,
            path=ep.path,
            parameter_metadata=pmeta,
            discovery_sources=sources,
            status_code=ep.status_code,
            asset_exposure_score=int(asset.exposure_score or 0) if asset else 0,
            is_primary_asset=bool(asset.is_primary) if asset else True,
            authentication_required=ep.authentication_required,
            auth_inference_source=ep.auth_inference_source,
            is_form_hint=bool(ep.is_form),
            is_api_hint=bool(ep.is_api),
        )
        ep.parameter_metadata = assessed.parameter_metadata
        ep.endpoint_category = assessed.endpoint_category
        ep.priority_score = assessed.priority_score
        ep.priority_tier = assessed.priority_tier
        ep.priority_reasons = assessed.priority_reasons
        ep.is_api = assessed.is_api
        ep.is_form = assessed.is_form
        ep.has_params = assessed.has_params
        tier_counts[assessed.priority_tier] = tier_counts.get(assessed.priority_tier, 0) + 1

    await db.flush()
    return {
        "assets_updated": assets_updated,
        "endpoints_reprioritized": len(endpoints),
        "priority_counts": tier_counts,
    }
