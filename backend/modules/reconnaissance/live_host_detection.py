"""
Live host detection.

Probes a list of target URLs/hostnames to confirm which are reachable
and collects basic response metadata.

Uses the httpx CLI adapter when available; falls back to the Python
httpx library for a simpler probe when the CLI is not installed.

Every host probed must already be validated as in-scope by the caller.
This module does NOT perform scope checking.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from backend.integrations.httpx_adapter import HttpxAdapter

logger = logging.getLogger("Vulnivity.modules.recon.live_host")


@dataclass
class LiveHostResult:
    url: str
    reachable: bool
    status_code: int | None = None
    title: str | None = None
    webserver: str | None = None
    content_type: str | None = None
    technologies: list[str] = field(default_factory=list)
    response_headers: dict[str, str] = field(default_factory=dict)
    redirect_chain: list[int] = field(default_factory=list)
    cdn: bool = False
    error: str | None = None
    discovery_source: str = "httpx"
    probed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


async def probe_host(url: str, timeout: int = 10, assessment_id: str | None = None) -> LiveHostResult:
    """
    Probe a single URL for HTTP reachability.
    Returns a LiveHostResult regardless of success.
    """
    adapter = HttpxAdapter()
    avail = adapter.check_availability()

    if avail.available:
        config: dict = {"timeout": timeout, "include_response_headers": True}
        if assessment_id:
            config["assessment_id"] = assessment_id
        result = await adapter.execute(url, config=config)
        if result.success or result.stdout.strip():
            parsed = adapter.parse_output(result)
            normalized = adapter.normalize_findings(parsed)
            if normalized:
                h = normalized[0]
                return LiveHostResult(
                    url=h.get("url", url),
                    reachable=True,
                    status_code=h.get("status_code"),
                    title=h.get("title"),
                    webserver=h.get("webserver"),
                    content_type=h.get("content_type"),
                    technologies=h.get("technologies") or [],
                    response_headers=h.get("response_headers") or {},
                    redirect_chain=h.get("redirect_chain") or [],
                    cdn=bool(h.get("cdn")),
                    discovery_source="httpx",
                )
        logger.info("httpx CLI produced no JSONL for %s — using Python fallback", url)

    # Python-library fallback (CLI unavailable or produced no output)
    logger.info("Using Python httpx fallback for %s", url)
    fallback = await adapter.probe_fallback(url, timeout=timeout)
    if fallback:
        h = fallback[0]
        return LiveHostResult(
            url=h.get("url", url),
            reachable=True,
            status_code=h.get("status_code"),
            title=h.get("title"),
            webserver=h.get("webserver"),
            content_type=h.get("content_type"),
            technologies=h.get("technologies") or [],
            response_headers=h.get("response_headers") or {},
            redirect_chain=[],
            cdn=False,
            discovery_source="httpx_fallback",
        )
    return LiveHostResult(url=url, reachable=False, error="All probe methods failed", discovery_source="httpx_fallback")


async def probe_hosts(urls: list[str], timeout: int = 10, concurrency: int = 5, assessment_id: str | None = None) -> list[LiveHostResult]:
    """Probe multiple URLs with bounded concurrency."""
    sem = asyncio.Semaphore(concurrency)

    async def _probe(url: str) -> LiveHostResult:
        async with sem:
            return await probe_host(url, timeout=timeout, assessment_id=assessment_id)

    return await asyncio.gather(*[_probe(u) for u in urls])
