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
    DEFAULT_TIMEOUT: int | None = None
    PLATFORM_NOTES = "Install from https://github.com/projectdiscovery/subfinder/releases"

    @property
    def tool_name(self) -> str:
        return "subfinder"

    def _resolve_executable(self) -> str | None:
        """Resolve subfinder: explicit override → config → PATH → absolute fallback."""
        if self._executable_override:
            return self._executable_override
        try:
            from backend.config import settings
            configured = settings.subfinder_executable or settings.SUBFINDER_PATH
        except Exception:
            configured = ""
        if configured and os.path.isfile(configured):
            return configured
        import shutil
        found = shutil.which("subfinder")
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
                prefer_contains=("Current Version", "subfinder"),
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
        exe = self._resolve_executable() or "subfinder"
        # target here is a domain like "example.com"
        raw_src_timeout = config.get("timeout", 30)
        src_timeout = int(raw_src_timeout) if raw_src_timeout and int(raw_src_timeout) > 0 else 30
        args = [
            exe,
            "-d", target,
            "-json",
            "-silent",
            "-duc",
            "-timeout", str(src_timeout),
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
