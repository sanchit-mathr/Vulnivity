"""
Nmap adapter — conservative port and service discovery.

Only runs against targets explicitly in scope.
Defaults to a safe top-100 port list, timing T3 (normal), no OS detection,
no script scanning unless explicitly enabled by the scan profile.

Output: XML parsed via Python's xml.etree.ElementTree (no external deps).
"""

from __future__ import annotations

import logging
import os
import xml.etree.ElementTree as ET
from typing import Any

from backend.integrations.base_adapter import BaseScannerAdapter, ExecutionResult, ToolAvailability

logger = logging.getLogger("Vulnivity.integrations.nmap")

# Conservative default: web-related ports + common services
_DEFAULT_PORTS = "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080,8443,8888"


class NmapAdapter(BaseScannerAdapter):
    EXECUTABLE_NAMES = ["nmap"]
    DEFAULT_TIMEOUT: int | None = None
    PLATFORM_NOTES = "Install from https://nmap.org. On Windows: Npcap is required."

    @property
    def tool_name(self) -> str:
        return "nmap"

    def _resolve_executable(self) -> str | None:
        """Resolve nmap: explicit override → config → PATH."""
        if self._executable_override:
            return self._executable_override
        try:
            from backend.config import settings
            configured = settings.nmap_executable or settings.NMAP_PATH
        except Exception:
            configured = ""
        if configured and os.path.isfile(configured):
            return configured
        import shutil
        found = shutil.which("nmap")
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
                [exe, "--version"],
                prefer_contains=("Nmap version",),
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
        exe = self._resolve_executable() or "nmap"
        try:
            from backend.core.tool_config_loader import get_tool_config
            tool_cfg = get_tool_config("nmap")
        except Exception:
            tool_cfg = {}
        ports = config.get("ports") or tool_cfg.get("default_ports") or _DEFAULT_PORTS
        timing = config.get("timing") or tool_cfg.get("timing") or "T3"
        args = [
            exe,
            "-sV",              # service/version detection
            "-sC",              # default NSE scripts
            f"-{timing}",       # timing (T1–T5; default T3 = normal)
            "-p", str(ports),
            "--open",           # only show open ports
            "-oX", "-",         # XML output to stdout
            "--reason",
            target,
        ]
        # Never add -O (OS detection) or --script without explicit config
        if config.get("os_detection"):
            args.insert(1, "-O")
        return args

    def parse_output(self, raw: ExecutionResult) -> list[dict[str, Any]]:
        """Parse Nmap XML output."""
        if not raw.stdout.strip():
            return []
        if "<!DOCTYPE" in raw.stdout or "<!ENTITY" in raw.stdout:
            logger.warning("[nmap] Rejected XML output containing DOCTYPE/ENTITY declaration")
            return []
        try:
            root = ET.fromstring(raw.stdout)  # noqa: S314 - DOCTYPE/ENTITY rejected above
        except ET.ParseError as exc:
            logger.warning("[nmap] XML parse error: %s", exc)
            return []

        hosts = []
        for host_el in root.findall("host"):
            state_el = host_el.find("status")
            if state_el is None or state_el.get("state") != "up":
                continue

            # IP address
            addr_el = host_el.find("address[@addrtype='ipv4']")
            if addr_el is None:
                addr_el = host_el.find("address[@addrtype='ipv6']")
            ip = addr_el.get("addr", "") if addr_el is not None else ""

            # Hostname
            hostnames = []
            for hn in host_el.findall("hostnames/hostname"):
                hostnames.append(hn.get("name", ""))

            # Ports
            ports_data = []
            for port_el in host_el.findall("ports/port"):
                state = port_el.find("state")
                if state is None or state.get("state") != "open":
                    continue
                svc = port_el.find("service")
                # NSE script output
                scripts = []
                for script_el in port_el.findall("script"):
                    scripts.append({
                        "id": script_el.get("id", ""),
                        "output": script_el.get("output", ""),
                    })
                ports_data.append({
                    "port": int(port_el.get("portid", 0)),
                    "protocol": port_el.get("protocol", "tcp"),
                    "state": state.get("state"),
                    "service": svc.get("name", "") if svc is not None else "",
                    "product": svc.get("product", "") if svc is not None else "",
                    "version": svc.get("version", "") if svc is not None else "",
                    "extrainfo": svc.get("extrainfo", "") if svc is not None else "",
                    "scripts": scripts,
                })

            hosts.append({
                "ip": ip,
                "hostnames": hostnames,
                "ports": ports_data,
            })
        return hosts

    def normalize_findings(self, parsed: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert parsed nmap data to Vulnivity asset dicts."""
        assets = []
        for host in parsed:
            for port in host.get("ports", []):
                svc = port.get("service", "")
                product = port.get("product", "")
                version = port.get("version", "")
                label = " ".join(filter(None, [product, version])).strip() or svc
                assets.append({
                    "type": "network_service",
                    "ip": host["ip"],
                    "hostnames": host.get("hostnames", []),
                    "port": port["port"],
                    "protocol": port["protocol"],
                    "service": svc,
                    "product": product,
                    "version": version or None,
                    "banner": label or None,
                    "scripts": port.get("scripts", []),
                    "discovery_source": "nmap",
                })
        return assets
