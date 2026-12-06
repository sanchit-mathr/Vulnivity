"""
Network discovery module.

Wraps the Nmap adapter. Only runs when explicitly enabled via scan profile
(standard or comprehensive) and only against targets in scope.

Returns open ports/services as network asset records.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from urllib.parse import urlparse

from backend.integrations.nmap_adapter import NmapAdapter

logger = logging.getLogger("Vulnivity.modules.recon.network_discovery")


@dataclass
class NetworkService:
    ip: str
    hostnames: list[str]
    port: int
    protocol: str
    service: str
    product: str | None
    version: str | None
    banner: str | None
    discovery_source: str = "nmap"


async def discover_network_services(
    target_url: str,
    ports: str | None = None,
    timeout: int = 120,
    assessment_id: str | None = None,
) -> tuple[list[NetworkService], str | None]:
    """
    Run Nmap against the resolved host in target_url.
    Returns (services_list, warning_or_none).
    """
    hostname = urlparse(target_url).hostname or ""
    if not hostname:
        return [], "Could not extract hostname from target URL"

    adapter = NmapAdapter()
    avail = adapter.check_availability()
    if not avail.available:
        return [], f"Nmap not installed — network discovery skipped. {avail.platform_notes or ''}"

    config: dict = {}
    if ports:
        config["ports"] = ports
    if assessment_id:
        config["assessment_id"] = assessment_id

    result = await adapter.execute(hostname, config=config, timeout=timeout + 10)

    if not result.success and not result.stdout.strip():
        return [], f"Nmap execution failed: {result.error or 'No XML output'}"

    parsed = adapter.parse_output(result)
    normalized = adapter.normalize_findings(parsed)

    services = [
        NetworkService(
            ip=item["ip"],
            hostnames=item.get("hostnames") or [],
            port=item["port"],
            protocol=item.get("protocol", "tcp"),
            service=item.get("service", ""),
            product=item.get("product") or None,
            version=item.get("version") or None,
            banner=item.get("banner") or None,
        )
        for item in normalized
    ]
    logger.info("Network discovery: %d open services found on %s", len(services), hostname)
    return services, None
