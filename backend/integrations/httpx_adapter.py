"""
httpx adapter — probes live HTTP/HTTPS services and collects response metadata.

Uses projectdiscovery/httpx (the CLI tool), not the Python httpx library.
Output format: JSONL (-json flag).

If the CLI tool is not installed (or the wrong httpx is found), falls back to the
Python httpx library for basic probing so at least HTTP status and headers are collected.
"""

from __future__ import annotations

import json
import logging
import subprocess
from typing import Any

import httpx as _httpx_lib  # Python library — fallback only

from backend.integrations.base_adapter import (
    BaseScannerAdapter,
    ExecutionResult,
    ToolAvailability,
)

logger = logging.getLogger("Vulnivity.integrations.httpx")


class HttpxAdapter(BaseScannerAdapter):
    """Wraps the projectdiscovery httpx CLI tool, with Python-library fallback."""

    EXECUTABLE_NAMES = ["httpx"]
    DEFAULT_TIMEOUT = 60
    PLATFORM_NOTES = "Install from https://github.com/projectdiscovery/httpx/releases"

    @property
    def tool_name(self) -> str:
        return "httpx"

    def check_availability(self) -> ToolAvailability:
        """
        Override to distinguish projectdiscovery/httpx from the Python pip httpx script.
        Both may appear on PATH as 'httpx' but they accept different arguments.
        """
        if self._cached_availability is not None:
            return self._cached_availability

        exe = self._resolve_executable()
        if exe is None:
            result = ToolAvailability(
                available=False,
                error=f"Executable not found in PATH: {self.EXECUTABLE_NAMES}",
                platform_notes=self.PLATFORM_NOTES,
            )
            self._cached_availability = result
            return result

        # Probe: projectdiscovery httpx responds to -version with "Current Version: ..."
        try:
            probe = subprocess.run(
                [exe, "-version"],
                capture_output=True, text=True, timeout=5,
            )
            combined = (probe.stdout + probe.stderr).lower()
            if "projectdiscovery" in combined or "current version" in combined:
                result = ToolAvailability(available=True, executable_path=exe)
            else:
                # Likely the Python httpx CLI from pip — not what we need
                result = ToolAvailability(
                    available=False,
                    error=(
                        "Found 'httpx' on PATH but it appears to be the Python httpx CLI "
                        "(pip package), not projectdiscovery/httpx. "
                        "Install the correct tool or set HTTPX_EXECUTABLE in .env."
                    ),
                    platform_notes=self.PLATFORM_NOTES,
                )
        except Exception:
            # Cannot determine — mark available and let execution fail naturally
            result = ToolAvailability(available=True, executable_path=exe)

        self._cached_availability = result
        return result

    def _build_arguments(self, target: str, config: dict[str, Any]) -> list[str]:
        exe = self._resolve_executable() or "httpx"
        args = [
            exe,
            "-u", target,
            "-json",
            "-silent",
            "-title",
            "-server",
            "-tech-detect",
            "-status-code",
            "-content-length",
            "-follow-redirects",
            "-timeout", str(config.get("timeout", 10)),
        ]
        if config.get("include_response_headers"):
            args += ["-include-response-header"]
        return args

    def parse_output(self, raw: ExecutionResult) -> list[dict[str, Any]]:
        """Parse JSONL output — one JSON object per line."""
        results = []
        for line in raw.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                results.append(json.loads(line))
            except json.JSONDecodeError:
                logger.debug("[httpx] Skipping non-JSON line: %s", line[:80])
        return results

    def normalize_findings(self, parsed: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert httpx JSONL records to Vulnivity asset/technology dicts."""
        assets = []
        for item in parsed:
            if item.get("failed"):
                continue
            asset: dict[str, Any] = {
                "type": "http_service",
                "url": item.get("url") or item.get("input", ""),
                "status_code": item.get("status_code"),
                "title": item.get("title"),
                "webserver": item.get("webserver") or item.get("server"),
                "content_length": item.get("content_length"),
                "content_type": item.get("content_type"),
                "host": item.get("host"),
                "port": item.get("port"),
                "scheme": item.get("scheme"),
                "cdn": item.get("cdn", False),
                "technologies": item.get("tech") or [],
                "response_headers": item.get("response_header") or {},
                "redirect_chain": item.get("chain_status_codes") or [],
                "discovery_source": "httpx",
            }
            assets.append(asset)
        return assets

    # ------------------------------------------------------------------
    # Python-library fallback (used when CLI not installed or wrong version)
    # ------------------------------------------------------------------

    async def probe_fallback(
        self, target: str, timeout: int = 10
    ) -> list[dict[str, Any]]:
        """
        Minimal HTTP probe using the Python httpx library.
        Returns a single-item list in the same normalised format.
        """
        try:
            async with _httpx_lib.AsyncClient(
                follow_redirects=True,
                timeout=timeout,
                verify=False,  # noqa: S501
            ) as client:
                resp = await client.get(target)

            techs = []
            server = resp.headers.get("server", "")
            x_powered = resp.headers.get("x-powered-by", "")
            if server:
                techs.append(server)
            if x_powered:
                techs.append(x_powered)

            title = ""
            ct = resp.headers.get("content-type", "")
            if "html" in ct:
                body = resp.text[:8192]
                start = body.lower().find("<title>")
                end = body.lower().find("</title>")
                if start != -1 and end != -1:
                    title = body[start + 7:end].strip()[:200]

            return [{
                "type": "http_service",
                "url": str(resp.url),
                "status_code": resp.status_code,
                "title": title or None,
                "webserver": server or None,
                "content_length": len(resp.content),
                "content_type": ct or None,
                "host": resp.url.host,
                "port": resp.url.port,
                "scheme": resp.url.scheme,
                "cdn": False,
                "technologies": techs,
                "response_headers": dict(resp.headers),
                "redirect_chain": [],
                "discovery_source": "httpx_fallback",
            }]
        except Exception as exc:
            logger.warning("[httpx_fallback] Probe failed for %s: %s", target, exc)
            return []
