"""
Result normalizer — persists reconnaissance results to the database.

Converts the in-memory data structures from the recon/mapping/tech modules
into Asset, Endpoint, and Technology ORM records.

Rules:
- Every asset is deduped against existing records for the same assessment.
- Every technology is deduped by (assessment_id, technology_name).
- Every endpoint is deduped by (assessment_id, method, url).
- Never overwrites manually curated records.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import Asset, Endpoint, Technology
from backend.modules.mapping.endpoint_mapper import DiscoveredEndpoint
from backend.modules.reconnaissance.live_host_detection import LiveHostResult
from backend.modules.reconnaissance.network_discovery import NetworkService
from backend.modules.reconnaissance.subdomain_discovery import SubdomainCandidate
from backend.modules.reconnaissance.technology_detection import TechnologyDetection

logger = logging.getLogger("Vulnivity.core.result_normalizer")


async def persist_live_host(
    db: AsyncSession,
    assessment_id: str,
    host_result: LiveHostResult,
    parent_asset_id: str | None = None,
) -> Asset | None:
    """Persist an HTTP service asset. Returns the Asset or None if skipped."""
    if not host_result.reachable:
        return None

    # Dedup: same assessment + asset_value
    existing = await db.execute(
        select(Asset).where(
            Asset.assessment_id == assessment_id,
            Asset.asset_value == host_result.url,
        )
    )
    if existing.scalar_one_or_none():
        return None  # Already recorded

    asset = Asset(
        assessment_id=assessment_id,
        asset_type="http_service",
        asset_value=host_result.url,
        parent_asset_id=parent_asset_id,
        discovery_source=host_result.discovery_source,
        confidence="high",
        evidence=(
            f"HTTP {host_result.status_code}"
            + (f" — {host_result.title}" if host_result.title else "")
        ),
        discovered_at=datetime.now(timezone.utc),
    )
    db.add(asset)
    await db.flush()
    logger.debug("Persisted live host: %s", host_result.url)
    return asset


async def persist_subdomain_candidate(
    db: AsyncSession,
    assessment_id: str,
    candidate: SubdomainCandidate,
) -> Asset | None:
    """Persist a subdomain candidate (regardless of scope status)."""
    existing = await db.execute(
        select(Asset).where(
            Asset.assessment_id == assessment_id,
            Asset.asset_value == candidate.hostname,
        )
    )
    if existing.scalar_one_or_none():
        return None

    asset = Asset(
        assessment_id=assessment_id,
        asset_type="subdomain",
        asset_value=candidate.hostname,
        discovery_source="subfinder",
        confidence="medium" if not candidate.in_scope else "high",
        evidence=(
            f"Sources: {', '.join(candidate.sources[:5])}"
            + (" [IN SCOPE]" if candidate.in_scope else " [OUT OF SCOPE — not scanned]")
        ),
        discovered_at=datetime.now(timezone.utc),
    )
    db.add(asset)
    await db.flush()
    return asset


async def persist_network_service(
    db: AsyncSession,
    assessment_id: str,
    service: NetworkService,
    parent_asset_id: str | None = None,
) -> Asset | None:
    """Persist a network service (open port) as an asset."""
    asset_value = f"{service.ip}:{service.port}/{service.protocol}"
    existing = await db.execute(
        select(Asset).where(
            Asset.assessment_id == assessment_id,
            Asset.asset_value == asset_value,
        )
    )
    if existing.scalar_one_or_none():
        return None

    asset = Asset(
        assessment_id=assessment_id,
        asset_type="network_service",
        asset_value=asset_value,
        parent_asset_id=parent_asset_id,
        discovery_source="nmap",
        confidence="high",
        evidence=f"{service.service} {service.product or ''} {service.version or ''}".strip(),
        discovered_at=datetime.now(timezone.utc),
    )
    db.add(asset)
    await db.flush()
    return asset


async def persist_technology(
    db: AsyncSession,
    assessment_id: str,
    detection: TechnologyDetection,
    asset_id: str | None = None,
) -> Technology | None:
    """Persist a technology detection. Deduped by (assessment_id, tech_name)."""
    existing = await db.execute(
        select(Technology).where(
            Technology.assessment_id == assessment_id,
            Technology.technology_name == detection.name,
        )
    )
    if existing.scalar_one_or_none():
        return None

    tech = Technology(
        assessment_id=assessment_id,
        asset_id=asset_id,
        technology_name=detection.name,
        version=detection.version,
        detection_source=detection.detection_source,
        confidence=detection.confidence,
        evidence=detection.evidence[:500],
        detected_at=datetime.now(timezone.utc),
    )
    db.add(tech)
    await db.flush()
    return tech


async def persist_endpoint(
    db: AsyncSession,
    assessment_id: str,
    ep: DiscoveredEndpoint,
    asset_id: str | None = None,
) -> Endpoint | None:
    """Persist a discovered endpoint. Deduped by (assessment_id, method, url)."""
    existing = await db.execute(
        select(Endpoint).where(
            Endpoint.assessment_id == assessment_id,
            Endpoint.http_method == ep.method,
            Endpoint.url == ep.url,
        )
    )
    if existing.scalar_one_or_none():
        return None

    endpoint = Endpoint(
        assessment_id=assessment_id,
        asset_id=asset_id,
        url=ep.url,
        path=ep.path,
        http_method=ep.method,
        parameters=ep.parameters or None,
        content_type=ep.content_type,
        authentication_required=ep.authentication_required,
        discovery_source=ep.discovery_source,
        status_code=ep.status_code,
        discovered_at=datetime.now(timezone.utc),
    )
    db.add(endpoint)
    await db.flush()
    return endpoint
