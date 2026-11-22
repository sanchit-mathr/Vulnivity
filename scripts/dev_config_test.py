#!/usr/bin/env python3
"""Dev-only: test Phase 4 config checks against reference targets."""
import asyncio, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

import httpx
from backend.modules.vulnerability_assessment.security_headers import check_security_headers
from backend.modules.vulnerability_assessment.cookie_assessment import check_cookies
from backend.modules.vulnerability_assessment.cors_assessment import check_cors
from backend.modules.vulnerability_assessment.redirect_assessment import check_redirects
from backend.modules.vulnerability_assessment.information_disclosure import check_information_disclosure

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


async def run_checks(url: str) -> None:
    print(f"\n{'='*60}")
    print(f"Target: {url}")
    print('='*60)
    is_https = url.startswith("https://")

    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10, verify=False) as client:
            resp = await client.get(url)
        headers = dict(resp.headers)
        body = resp.text[:65536]
        print(f"HTTP {resp.status_code}  content-type={resp.headers.get('content-type','?')[:40]}")
    except Exception as exc:
        print(f"Fetch failed: {exc}"); return

    all_findings = []
    all_findings += [(f.rule_id, f.severity, f.title) for f in check_security_headers(headers, url, is_https)]
    all_findings += [(f.rule_id, f.severity, f.title) for f in check_cookies(headers, url, is_https)]
    all_findings += [(f.rule_id, f.severity, f.title) for f in await check_cors(url)]
    all_findings += [(f.rule_id, f.severity, f.title) for f in await check_redirects(url)]
    all_findings += [(f.rule_id, f.severity, f.title) for f in await check_information_disclosure(url, headers, body)]

    all_findings.sort(key=lambda x: SEV_ORDER.get(x[1], 99))
    print(f"\n{len(all_findings)} potential findings:")
    for rule_id, sev, title in all_findings:
        print(f"  [{sev.upper():14s}] [{rule_id}] {title}")


async def main():
    for target in ["https://ginandjuice.shop/", "https://google-gruyere.appspot.com/"]:
        try:
            await run_checks(target)
        except Exception as exc:
            print(f"\nError on {target}: {exc}")

asyncio.run(main())
