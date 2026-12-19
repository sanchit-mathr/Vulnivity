"""
Tool availability manager.
Checks whether each external security tool is installed and returns its version.
Never fabricates availability results.
ZAP inventory is read-only and separate from runtime execution.
"""

import asyncio
import logging
import shutil
import time
import weakref
from dataclasses import dataclass
from typing import Any

from backend.config import settings
from backend.integrations.httpx_adapter import HttpxAdapter
from backend.integrations.katana_adapter import KatanaAdapter
from backend.integrations.nmap_adapter import NmapAdapter
from backend.integrations.nuclei_adapter import NucleiAdapter
from backend.integrations.subfinder_adapter import SubfinderAdapter
from backend.integrations.testssl_adapter import TestSSLAdapter
from backend.integrations.zap_adapter import ZapAdapter

logger = logging.getLogger("Vulnivity.core.tool_manager")


@dataclass
class ToolStatus:
    name: str
    executable: str
    available: bool = False
    version: str | None = None
    error: str | None = None
    platform_notes: str | None = None
    readiness: dict | None = None
    error_code: str | None = None


# Registry of tools with their version-check commands
_TOOL_REGISTRY: list[dict] = [
    {
        "name": "OWASP ZAP",
        "key": "zap",
        "executable_setting": "zap_executable",
        "fallback_names": ["zap.sh", "zap.bat", "zaproxy"],
        "version_args": ["-version"],
        "platform_notes": "Requires Java. On Windows, use ZAP GUI or WSL2.",
    },
    {
        "name": "Nuclei",
        "key": "nuclei",
        "executable_setting": "nuclei_executable",
        "fallback_names": ["nuclei"],
        "version_args": ["-version"],
        "platform_notes": "Available for Windows, Linux, and macOS.",
    },
    {
        "name": "Nmap",
        "key": "nmap",
        "executable_setting": "nmap_executable",
        "fallback_names": ["nmap"],
        "version_args": ["--version"],
        "platform_notes": "Windows installer available at nmap.org.",
    },
    {
        "name": "Subfinder",
        "key": "subfinder",
        "executable_setting": "subfinder_executable",
        "fallback_names": ["subfinder"],
        "version_args": ["-version"],
        "platform_notes": "Available for Windows, Linux, and macOS.",
    },
    {
        "name": "httpx",
        "key": "httpx",
        "executable_setting": "httpx_executable",
        "fallback_names": ["httpx"],
        "version_args": ["-version"],
        "platform_notes": "Available for Windows, Linux, and macOS.",
    },
    {
        "name": "Katana",
        "key": "katana",
        "executable_setting": "katana_executable",
        "fallback_names": ["katana"],
        "version_args": ["-version"],
        "platform_notes": "Available for Windows, Linux, and macOS.",
    },
    {
        "name": "testssl.sh",
        "key": "testssl",
        "executable_setting": "testssl_executable",
        "fallback_names": ["testssl.sh", "testssl"],
        "version_args": ["--version"],
        "platform_notes": "Optional on Windows (requires Git Bash or WSL2); native Python TLS checks run automatically when unavailable.",
    },
]

# Adapter instances for all 7 integrated tools
_ADAPTER_MAP: dict[str, Any] = {
    "subfinder": SubfinderAdapter(),
    "httpx": HttpxAdapter(),
    "nmap": NmapAdapter(),
    "katana": KatanaAdapter(),
    "nuclei": NucleiAdapter(),
    "zap": ZapAdapter(),
    "testssl": TestSSLAdapter(),
}
_DEFAULT_REGISTRY_KEYS = tuple(t["key"] for t in _TOOL_REGISTRY)


class ToolManager:
    """Checks availability of external security tools using safe subprocess calls."""

    _CACHE_TTL_SECONDS = 30.0

    def __init__(self) -> None:
        self._loop_locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
            weakref.WeakKeyDictionary()
        )
        self._status_cache: list[dict] | None = None
        self._cache_expires_at: float = 0.0

    def _get_loop_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        lock = self._loop_locks.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            self._loop_locks[loop] = lock
        return lock

    async def check_tool(self, tool_def: dict) -> ToolStatus:
        name = tool_def["name"]
        key = tool_def["key"]

        if key == "zap":
            inventory = await asyncio.to_thread(_ADAPTER_MAP[key].inventory_diagnostic)
            return ToolStatus(
                name=name, executable=inventory["executable"], version=inventory["version"],
                error=inventory["error"] or inventory["endpoint_error"], readiness=inventory,
                error_code=inventory["error_code"],
                platform_notes="Runtime and connectivity unchecked. Assessment functionality unverified.",
            )

        # Other tools retain their existing checks (run off the event loop so
        # blocking subprocess probes such as WSL/version checks do not stall API routes).
        if key in _ADAPTER_MAP:
            adapter = _ADAPTER_MAP[key]

            def _probe() -> Any:
                # Reset cached availability so each uncached probe reflects current environment.
                adapter._cached_availability = None  # type: ignore[attr-defined]
                return adapter.check_availability()  # type: ignore[attr-defined]

            avail = await asyncio.to_thread(_probe)
            exe = avail.executable_path or tool_def["fallback_names"][0]
            return ToolStatus(
                name=name,
                executable=exe,
                available=avail.available,
                version=avail.version,
                error=avail.error,
                error_code=getattr(avail, "error_code", None),
                platform_notes=avail.platform_notes,
            )

        # Legacy path for tools without an adapter (e.g. testssl)
        configured = getattr(settings, tool_def["executable_setting"], "")
        if configured:
            executable = configured
        else:
            executable = None
            for fallback in tool_def["fallback_names"]:
                found = shutil.which(fallback)
                if found:
                    executable = found
                    break

        if executable is None:
            return ToolStatus(
                name=name,
                executable=tool_def["fallback_names"][0],
                available=False,
                error="Executable not found in PATH",
                platform_notes=tool_def.get("platform_notes"),
            )

        # Safe subprocess call — argument array, no shell=True
        try:
            proc = await asyncio.create_subprocess_exec(
                executable,
                *tool_def["version_args"],
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
            except TimeoutError:
                proc.kill()
                return ToolStatus(
                    name=name,
                    executable=executable,
                    available=False,
                    error="Version check timed out", error_code="TOOL-TIMEOUT",
                    platform_notes=tool_def.get("platform_notes"),
                )

            if proc.returncode != 0:
                return ToolStatus(name=name, executable=executable, error_code="TOOL-EXIT",
                                  error=f"Version check exited with status {proc.returncode}.")
            output = (stdout or stderr or b"").decode("utf-8", errors="replace").strip()
            version_line = output.splitlines()[0] if output else "unknown"

            return ToolStatus(
                name=name,
                executable=executable,
                available=True,
                version=version_line,
                platform_notes=tool_def.get("platform_notes"),
            )
        except FileNotFoundError:
            return ToolStatus(
                name=name,
                executable=executable,
                available=False,
                error="File not found",
                platform_notes=tool_def.get("platform_notes"),
            )
        except Exception as exc:
            logger.warning("tool=%s code=TOOL-CHECK exception=%s", name, type(exc).__name__)
            return ToolStatus(
                name=name,
                executable=executable,
                available=False,
                error="Dependency check failed.", error_code="TOOL-CHECK",
                platform_notes=tool_def.get("platform_notes"),
            )

    async def _status_with_diagnostics(self, definition: dict) -> ToolStatus:
        from backend.core.event_manager import public_message
        try:
            row = await self.check_tool(definition)
        except Exception as exc:
            logger.error("tool=%s code=TOOL-CHECK exception=%s", definition["key"], type(exc).__name__)
            row = ToolStatus(name=definition["name"], executable="", error_code="TOOL-CHECK",
                             error="Dependency check failed.")
        if row.error:
            row.error = public_message(row.error)
        if not row.available and not row.readiness:
            row.error_code = row.error_code or "TOOL-UNAVAILABLE"
            row.error = row.error or "The dependency check did not confirm availability."
        logger.log(logging.WARNING if row.error_code else logging.INFO,
                   "event=dependency_status tool=%s available=%s code=%s",
                   definition["key"], row.available, row.error_code or "-")
        return row

    async def _collect_all_tools(self) -> list[dict]:
        results = await asyncio.gather(
            *[self._status_with_diagnostics(tool) for tool in _TOOL_REGISTRY],
            return_exceptions=False,
        )
        return [
            {
                "name": r.name,
                "executable": r.executable,
                "available": r.available,
                "version": r.version,
                "error": r.error,
                "error_code": r.error_code,
                "platform_notes": r.platform_notes,
                **({"readiness": r.readiness} if r.readiness else {}),
            }
            for r in results
        ]

    async def check_all_tools(self, *, refresh: bool = False) -> list[dict]:
        cache_eligible = (
            tuple(t["key"] for t in _TOOL_REGISTRY) == _DEFAULT_REGISTRY_KEYS
            and type(self).check_tool is _BASE_CHECK_TOOL
        )
        if not cache_eligible:
            return await self._collect_all_tools()

        async with self._get_loop_lock():
            if not refresh and self._status_cache is not None and time.monotonic() < self._cache_expires_at:
                return [dict(row) for row in self._status_cache]
            payload = await self._collect_all_tools()
            self._status_cache = payload
            self._cache_expires_at = time.monotonic() + self._CACHE_TTL_SECONDS
            return [dict(row) for row in payload]

    def get_tool_status_dict(self) -> dict[str, dict]:
        """
        Return a synchronous snapshot of the 6 primary tools' adapter availability.
        Each key is the tool name; value is {available, version, path}.
        Uses cached availability from adapters (or checks fresh if not cached).
        """
        result: dict[str, dict] = {}
        for key, adapter in _ADAPTER_MAP.items():
            if key == "zap":
                inventory = adapter.inventory_diagnostic()
                result[key] = {
                    "available": False, "version": inventory["version"],
                    "path": inventory["executable"], "error": inventory["error"] or inventory["endpoint_error"],
                    "readiness": inventory,
                }
                continue
            avail = adapter.check_availability()  # type: ignore[attr-defined]
            result[key] = {
                "available": avail.available,
                "version": avail.version,
                "path": avail.executable_path or "",
                "error": avail.error,
            }
        return result


_BASE_CHECK_TOOL = ToolManager.check_tool


def get_zap_adapter() -> ZapAdapter:
    """Return the shared OWASP ZAP adapter instance."""
    return _ADAPTER_MAP["zap"]
