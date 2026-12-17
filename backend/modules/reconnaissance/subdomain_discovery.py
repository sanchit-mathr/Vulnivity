"""
Subdomain discovery module.

Wraps the Subfinder adapter and applies scope validation to every result.
Discovered subdomains are returned as candidates — the caller decides
whether to persist them and must check scope before scanning.

If Subfinder is not installed, returns an empty list with a clear message.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from urllib.parse import urlparse

from backend.core.scope_manager import ScopeManager
from backend.integrations.subfinder_adapter import SubfinderAdapter

logger = logging.getLogger("Vulnivity.modules.recon.subdomain_discovery")


@dataclass
class SubdomainCandidate:
    hostname: str
    in_scope: bool
    sources: list[str] = field(default_factory=list)
    ip_addresses: list[str] = field(default_factory=list)
    discovery_source: str = "subfinder"


async def discover_subdomains(
    target_url: str,
    scope_manager: ScopeManager,
    rate_limit: int = 10,
    timeout: int | None = None,
    assessment_id: str | None = None,
) -> tuple[list[SubdomainCandidate], str | None]:
    """
    Discover subdomains for the domain in target_url.

    Returns:
        (candidates, warning_message)
        warning_message is non-None when the tool is unavailable.
    """
    domain = urlparse(target_url).hostname or ""
    if not domain:
        return [], "Could not extract domain from target URL"

    adapter = SubfinderAdapter()
    avail = adapter.check_availability()

    if not avail.available:
        logger.info("Subfinder not available: %s", avail.error)
        return [], f"Subfinder not installed — subdomain discovery skipped. {avail.platform_notes or ''}"

    config: dict = {"rate_limit": rate_limit, "timeout": 30}
    if assessment_id:
        config["assessment_id"] = assessment_id

    exec_timeout = (timeout + 10) if (timeout is not None and timeout > 0) else None
    result = await adapter.execute(
        domain,
        config=config,
        timeout=exec_timeout,
    )

    if not result.success and not result.stdout.strip():
        return [], f"Subfinder execution failed: {result.error or 'No output'}"

    parsed = adapter.parse_output(result)
    normalized = adapter.normalize_findings(parsed)

    candidates: list[SubdomainCandidate] = []
    for item in normalized:
        hostname = item.get("hostname", "")
        if not hostname:
            continue

        # Always check scope — discovered subdomains are NOT auto-approved
        test_url = f"https://{hostname}/"
        in_scope = scope_manager.is_in_scope(test_url)

        candidates.append(SubdomainCandidate(
            hostname=hostname,
            in_scope=in_scope,
            sources=item.get("sources") or [],
            ip_addresses=item.get("ip_addresses") or [],
        ))

    logger.info(
        "Subdomain discovery: found %d candidates (%d in scope) for %s",
        len(candidates),
        sum(1 for c in candidates if c.in_scope),
        domain,
    )
    return candidates, None
