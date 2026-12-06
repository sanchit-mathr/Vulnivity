"""
Katana adapter — fast web crawler for endpoint discovery.

Output: JSONL with -json flag.
Each line: {"timestamp": ..., "request": {"method": ..., "endpoint": ...},
            "response": {"status_code": ...}, ...}

Crawl limits are always enforced — no unbounded crawling.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any
from urllib.parse import urljoin, urlparse

from backend.integrations.base_adapter import BaseScannerAdapter, ExecutionResult

logger = logging.getLogger("Vulnivity.integrations.katana")


class KatanaAdapter(BaseScannerAdapter):
    EXECUTABLE_NAMES = ["katana"]
    DEFAULT_TIMEOUT = 180
    PLATFORM_NOTES = "Install from https://github.com/projectdiscovery/katana/releases"

    @property
    def tool_name(self) -> str:
        return "katana"

    def _resolve_executable(self) -> str | None:
        """Resolve katana: explicit override → PATH → absolute fallback from config."""
        if self._executable_override:
            return self._executable_override
        import shutil
        found = shutil.which("katana")
        if found:
            return found
        # Fallback to absolute path from config
        try:
            from backend.config import settings
            fallback = settings.KATANA_PATH
        except Exception:
            fallback = r"C:\Users\sanchit mathur\go\bin\katana.exe"
        if fallback and os.path.isfile(fallback):
            return fallback
        return None

    def _build_arguments(self, target: str, config: dict[str, Any]) -> list[str]:
        exe = self._resolve_executable() or "katana"
        depth = min(int(config.get("depth", 3)), 5)   # hard cap at 5
        max_urls = min(int(config.get("max_urls", 300)), 1000)
        rate = min(int(config.get("rate_limit", 10)), 50)
        timeout = int(config.get("request_timeout", 10))
        args = [
            exe,
            "-u", target,
            "-d", str(depth),
            "-c", str(rate),          # concurrency
            "-rl", str(rate),         # rate limit (req/s)
            "-timeout", str(timeout),
            "-json",
            "-silent",
            "-no-color",
            "-kf", "all",             # known files: robots.txt, sitemap.xml
            "-fx",                    # form extraction
            "-jc",                    # JavaScript parsing
            "-ct", str(max_urls),     # crawl limit: total URLs
        ]
        # Exclude logout/delete/destroy patterns to avoid accidental mutations
        args += ["-ef", "logout,signout,delete,destroy,remove"]
        return args

    def parse_output(self, raw: ExecutionResult) -> list[dict[str, Any]]:
        results = []
        for line in raw.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                results.append(obj)
            except json.JSONDecodeError:
                # Plain URL output (no -json flag)
                if line.startswith("http://") or line.startswith("https://"):
                    results.append({"request": {"endpoint": line, "method": "GET"}})
        return results

    def normalize_findings(self, parsed: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert Katana records to Vulnivity endpoint dicts."""
        endpoints = []
        seen: set[str] = set()

        for item in parsed:
            req = item.get("request") or {}
            resp = item.get("response") or {}
            url = req.get("endpoint") or req.get("url") or ""
            if not url:
                continue

            method = (req.get("method") or "GET").upper()
            key = f"{method}:{url}"
            if key in seen:
                continue
            seen.add(key)

            parsed_url = urlparse(url)
            endpoints.append({
                "type": "endpoint",
                "url": url,
                "path": parsed_url.path or "/",
                "method": method,
                "status_code": resp.get("status_code"),
                "content_type": resp.get("content_type"),
                "source": item.get("source") or "crawl",
                "discovery_source": "katana",
                "parameters": _extract_params(url, req),
            })
        return endpoints


def _extract_params(url: str, req: dict) -> dict:
    """Extract URL query params and form fields."""
    params: dict[str, str] = {}
    parsed = urlparse(url)
    if parsed.query:
        for part in parsed.query.split("&"):
            if "=" in part:
                k, _, v = part.partition("=")
                params[k] = v
    # Form body params from Katana
    for field in req.get("body", {}).get("params", []) or []:
        name = field.get("name") or field.get("key", "")
        if name:
            params[name] = ""
    return params
