"""
Tool availability manager.
Checks whether each external security tool is installed and returns its version.
Never fabricates availability results.
Uses the individual adapters for the 6 primary tools (subfinder, httpx, nmap,
katana, nuclei, zap) so check logic is consistent with how the tools are invoked.
"""

import asyncio
import logging
import shutil
from dataclasses import dataclass, field

from backend.config import settings
from backend.integrations.subfinder_adapter import SubfinderAdapter
from backend.integrations.httpx_adapter import HttpxAdapter
from backend.integrations.nmap_adapter import NmapAdapter
from backend.integrations.katana_adapter import KatanaAdapter
from backend.integrations.nuclei_adapter import NucleiAdapter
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
        "platform_notes": "Requires bash. On Windows, use WSL2.",
    },
]

# Adapter instances for the 6 primary tools
_ADAPTER_MAP: dict[str, object] = {
    "subfinder": SubfinderAdapter(),
    "httpx": HttpxAdapter(),
    "nmap": NmapAdapter(),
    "katana": KatanaAdapter(),
    "nuclei": NucleiAdapter(),
    "zap": ZapAdapter(),
}


class ToolManager:
    """Checks availability of external security tools using safe subprocess calls."""

    async def check_tool(self, tool_def: dict) -> ToolStatus:
        name = tool_def["name"]
        key = tool_def["key"]

        # Use adapter-based check for the 6 primary tools
        if key in _ADAPTER_MAP:
            adapter = _ADAPTER_MAP[key]
            # Reset cached availability so we always get a fresh result per check_all_tools call
            adapter._cached_availability = None  # type: ignore[attr-defined]
            avail = adapter.check_availability()  # type: ignore[attr-defined]
            exe = avail.executable_path or tool_def["fallback_names"][0]
            return ToolStatus(
                name=name,
                executable=exe,
                available=avail.available,
                version=avail.version,
                error=avail.error,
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
                    error="Version check timed out",
                    platform_notes=tool_def.get("platform_notes"),
                )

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
            logger.warning("Tool check failed for %s: %s", name, exc)
            return ToolStatus(
                name=name,
                executable=executable,
                available=False,
                error=str(exc),
                platform_notes=tool_def.get("platform_notes"),
            )

    async def check_all_tools(self) -> list[dict]:
        results = await asyncio.gather(
            *[self.check_tool(tool) for tool in _TOOL_REGISTRY],
            return_exceptions=False,
        )
        return [
            {
                "name": r.name,
                "executable": r.executable,
                "available": r.available,
                "version": r.version,
                "error": r.error,
                "platform_notes": r.platform_notes,
            }
            for r in results
        ]

    def get_tool_status_dict(self) -> dict[str, dict]:
        """
        Return a synchronous snapshot of the 6 primary tools' adapter availability.
        Each key is the tool name; value is {available, version, path}.
        Uses cached availability from adapters (or checks fresh if not cached).
        """
        result: dict[str, dict] = {}
        for key, adapter in _ADAPTER_MAP.items():
            avail = adapter.check_availability()  # type: ignore[attr-defined]
            result[key] = {
                "available": avail.available,
                "version": avail.version,
                "path": avail.executable_path or "",
                "error": avail.error,
            }
        return result
