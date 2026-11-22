#!/usr/bin/env python3
"""Dev-only probe test against reference targets. Not part of the application."""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from backend.modules.reconnaissance.live_host_detection import probe_host
from backend.modules.reconnaissance.technology_detection import (
    detect_from_headers, detect_from_httpx_output, deduplicate,
)
from backend.modules.mapping.endpoint_mapper import _fetch_robots, _fetch_sitemap
from backend.core.scope_manager import ScopeManager


async def test_target(url: str) -> None:
    print(f"\n=== Probing {url} ===")
    r = await probe_host(url)
    print(f"  reachable : {r.reachable}")
    print(f"  status    : {r.status_code}")
    print(f"  title     : {r.title}")
    print(f"  server    : {r.webserver}")
    print(f"  source    : {r.discovery_source}")

    if r.response_headers:
        detections = detect_from_headers(r.response_headers)
        detections += detect_from_httpx_output(
            {"technologies": r.technologies, "webserver": r.webserver}
        )
        deduped = deduplicate(detections)
        if deduped:
            print("  technologies detected:")
            for d in deduped:
                print(f"    - {d.name} v={d.version}  conf={d.confidence}  [{d.detection_source}]")

    from urllib.parse import urlparse
    hostname = urlparse(url).hostname or ""
    scope_mgr = ScopeManager([
        {"scope_type": "domain", "scope_value": hostname, "is_allowed": True}
    ])

    robots_eps = await _fetch_robots(url, scope_mgr)
    sitemap_eps = await _fetch_sitemap(url, scope_mgr)
    print(f"  robots.txt entries : {len(robots_eps)}")
    print(f"  sitemap.xml entries: {len(sitemap_eps)}")
    for ep in (robots_eps + sitemap_eps)[:5]:
        print(f"    {ep.method} {ep.url}")


async def main() -> None:
    targets = [
        "https://ginandjuice.shop/",
        "https://google-gruyere.appspot.com/",
    ]
    for t in targets:
        try:
            await test_target(t)
        except Exception as exc:
            print(f"  ERROR: {exc}")


if __name__ == "__main__":
    asyncio.run(main())
