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

from backend.integrations.base_adapter import BaseScannerAdapter, ExecutionResult

logger = logging.getLogger("Vulnivity.integrations.nmap")

# Conservative default: web-related ports + common services
_DEFAULT_PORTS = "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080,8443,8888"


class NmapAdapter(BaseScannerAdapter):
    EXECUTABLE_NAMES = ["nmap"]
    DEFAULT_TIMEOUT = 120
    PLATFORM_NOTES = "Install from https://nmap.org. On Windows: Npcap is required."

    @property
    def tool_name(self) -> str:
        return "nmap"

    def _resolve_executable(self) -> str | None:
        """Resolve nmap: explicit override → PATH → absolute fallback from config."""
        if self._executable_override:
            return self._executable_override
        import shutil
        found = shutil.which("nmap")
        if found:
            return found
        # Fallback to absolute path from config
        try:
            from backend.config import settings
            fallback = settings.NMAP_PATH
        except Exception:
            fallback = r"D:\tools\Nmap\nmap.exe"
        if fallback and os.path.isfile(fallback):
            return fallback
        return None

    def _build_arguments(self, target: str, config: dict[str, Any]) -> list[str]:
        exe = self._resolve_executable() or "nmap"
        ports = config.get("ports", _DEFAULT_PORTS)
        timing = config.get("timing", "T3")
        args = [
            exe,
            "-sV",              # service/version detection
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
        try:
            root = ET.fromstring(raw.stdout)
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
                ports_data.append({
                    "port": int(port_el.get("portid", 0)),
                    "protocol": port_el.get("protocol", "tcp"),
                    "state": state.get("state"),
                    "service": svc.get("name", "") if svc is not None else "",
                    "product": svc.get("product", "") if svc is not None else "",
                    "version": svc.get("version", "") if svc is not None else "",
                    "extrainfo": svc.get("extrainfo", "") if svc is not None else "",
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
                    "discovery_source": "nmap",
                })
        return assets
