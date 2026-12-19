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

from backend.integrations.base_adapter import BaseScannerAdapter, ExecutionResult, ToolAvailability

logger = logging.getLogger("Vulnivity.integrations.katana")

_EXCLUDED_PATH_TERMS = ("logout", "signout", "delete", "destroy", "remove")


class KatanaAdapter(BaseScannerAdapter):
    EXECUTABLE_NAMES = ["katana"]
    DEFAULT_TIMEOUT: int | None = None
    PLATFORM_NOTES = "Install from https://github.com/projectdiscovery/katana/releases"

    @property
    def tool_name(self) -> str:
        return "katana"

    def _resolve_executable(self) -> str | None:
        """Resolve katana: explicit override → config → PATH."""
        if self._executable_override:
            return self._executable_override
        try:
            from backend.config import settings
            configured = settings.katana_executable or settings.KATANA_PATH
        except Exception:
            configured = ""
        if configured and os.path.isfile(configured):
            return configured
        import shutil
        found = shutil.which("katana")
        if found:
            return found
        return None

    def check_availability(self) -> ToolAvailability:
        if self._cached_availability is not None:
            return self._cached_availability
        exe = self._resolve_executable()
        if exe is None:
            result = ToolAvailability(
                available=False,
                error=f"Executable not found in PATH: {self.EXECUTABLE_NAMES}",
                platform_notes=self.PLATFORM_NOTES,
            )
        else:
            version = self._probe_version(
                [exe, "-version"],
                prefer_contains=("Current Version", "katana"),
            )
            result = ToolAvailability(
                available=True,
                executable_path=exe,
                version=version,
                platform_notes=self.PLATFORM_NOTES,
            )
        self._cached_availability = result
        return result

    def _build_arguments(self, target: str, config: dict[str, Any]) -> list[str]:
        exe = self._resolve_executable() or "katana"
        depth = min(int(config.get("depth", 3)), 5)   # hard cap at 5
        rate = min(max(int(config.get("rate_limit", 10)), 1), 50)
        concurrency = min(max(int(config.get("concurrency", rate)), 1), 50)
        timeout = int(config.get("request_timeout", 10))
        crawl_duration_raw = config.get("crawl_duration")
        args = [
            exe,
            "-u", target,
            "-d", str(depth),
            "-c", str(concurrency),     # concurrency
            "-rl", str(rate),           # rate limit (req/s)
            "-timeout", str(timeout),
            "-jsonl",                   # Katana v1.x JSONL output flag
            "-silent",
            "-nc",                      # disable color output
            "-duc",                     # disable automatic update check
            "-kf", "all",               # known files: robots.txt, sitemap.xml
            "-fx",                      # form extraction
            "-jc",                      # JavaScript parsing
            "-fr", "(?i)(logout|signout|delete|destroy|remove)",
        ]
        if crawl_duration_raw is not None and int(crawl_duration_raw) > 0:
            args.extend(["-ct", f"{int(crawl_duration_raw)}s"])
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
                # Plain URL output (no -jsonl flag)
                if line.startswith("http://") or line.startswith("https://"):
                    results.append({"request": {"endpoint": line, "method": "GET"}})
        return results

    def normalize_findings(self, parsed: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert Katana records (including extracted HTML forms) to Vulnivity endpoint dicts."""
        endpoints = []
        seen: set[str] = set()

        def _is_excluded_path(url_value: str) -> bool:
            path_lower = (urlparse(url_value).path or "").lower()
            return any(f"/{term}" in path_lower for term in _EXCLUDED_PATH_TERMS)

        for item in parsed:
            req = item.get("request") or {}
            resp = item.get("response") or {}
            url = req.get("endpoint") or req.get("url") or ""
            if not url or _is_excluded_path(url):
                continue

            method = (req.get("method") or "GET").upper()
            key = f"{method}:{url}"
            if key not in seen:
                seen.add(key)
                resp_headers = resp.get("headers") or {}
                content_type = (
                    resp.get("content_type")
                    or resp_headers.get("Content-Type")
                    or resp_headers.get("content-type")
                )
                parsed_url = urlparse(url)
                endpoints.append({
                    "type": "endpoint",
                    "url": url,
                    "path": parsed_url.path or "/",
                    "method": method,
                    "status_code": resp.get("status_code"),
                    "content_type": content_type,
                    "source": item.get("source") or "crawl",
                    "discovery_source": "katana",
                    "parameters": _extract_params(url, req),
                })

            # Extract forms discovered via Katana -fx
            for form in resp.get("forms") or []:
                if not isinstance(form, dict):
                    continue
                action = form.get("action") or url
                if not action or _is_excluded_path(action):
                    continue
                if not action.startswith(("http://", "https://")):
                    action = urljoin(url, action)
                form_method = (form.get("method") or "GET").upper()
                form_key = f"{form_method}:{action}"
                if form_key in seen:
                    continue
                seen.add(form_key)
                raw_params = form.get("parameters") or []
                form_params = {str(p): "" for p in raw_params if p}
                parsed_action = urlparse(action)
                endpoints.append({
                    "type": "endpoint",
                    "url": action,
                    "path": parsed_action.path or "/",
                    "method": form_method,
                    "status_code": resp.get("status_code"),
                    "content_type": form.get("enctype"),
                    "source": "form",
                    "discovery_source": "katana",
                    "parameters": form_params,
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
