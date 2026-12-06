"""
Subfinder adapter — passive subdomain discovery.

Output: one subdomain per line (-oJ for JSON output with -json flag).
Subfinder output with -json is JSONL: {"host": "sub.example.com", "source": [...], ...}

IMPORTANT: Subfinder results are CANDIDATES, not automatically authorised targets.
Every discovered subdomain must be checked against the assessment scope before
any active scanner is pointed at it.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any

from backend.integrations.base_adapter import BaseScannerAdapter, ExecutionResult, ToolAvailability

logger = logging.getLogger("Vulnivity.integrations.subfinder")


class SubfinderAdapter(BaseScannerAdapter):
    EXECUTABLE_NAMES = ["subfinder"]
    DEFAULT_TIMEOUT = 120
    PLATFORM_NOTES = "Install from https://github.com/projectdiscovery/subfinder/releases"

    @property
    def tool_name(self) -> str:
        return "subfinder"

    def _resolve_executable(self) -> str | None:
        """Resolve subfinder: explicit override → PATH → absolute fallback from config."""
        if self._executable_override:
            return self._executable_override
        import shutil
        found = shutil.which("subfinder")
        if found:
            return found
        # Fallback to absolute path from config
        try:
            from backend.config import settings
            fallback = settings.SUBFINDER_PATH
        except Exception:
            fallback = r"C:\Users\sanchit mathur\go\bin\subfinder.exe"
        if fallback and os.path.isfile(fallback):
            return fallback
        return None

    def _build_arguments(self, target: str, config: dict[str, Any]) -> list[str]:
        exe = self._resolve_executable() or "subfinder"
        # target here is a domain like "example.com"
        args = [
            exe,
            "-d", target,
            "-json",
            "-silent",
            "-timeout", str(config.get("timeout", 30)),
        ]
        # Respect rate limit — subfinder supports -rate-limit
        rate = config.get("rate_limit", 10)
        args += ["-rate-limit", str(rate)]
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
                # Fallback: plain text mode (one hostname per line)
                if line and "." in line and not line.startswith("{"):
                    results.append({"host": line, "source": ["plaintext"]})
        return results

    def normalize_findings(self, parsed: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert subfinder records to Vulnivity asset candidate dicts."""
        candidates = []
        for item in parsed:
            host = item.get("host") or item.get("subdomain", "")
            if not host:
                continue
            candidates.append({
                "type": "subdomain_candidate",
                "hostname": host.lower().strip(),
                "sources": item.get("source") or item.get("sources") or [],
                "ip_addresses": item.get("ip") or item.get("ip_addresses") or [],
                "discovery_source": "subfinder",
                # Explicitly mark as CANDIDATE — scope must be checked before scanning
                "scope_verified": False,
            })
        return candidates
