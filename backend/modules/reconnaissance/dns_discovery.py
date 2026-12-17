"""
Passive/controlled DNS resolution helper for Stage C of Phase 4 reconnaissance.

Resolves A/AAAA records and canonical hostname for authorized targets without
performing zone transfers or intrusive DNS enumeration.
"""

from __future__ import annotations

import asyncio
import logging
import socket
from dataclasses import dataclass, field

logger = logging.getLogger("Vulnivity.modules.recon.dns")


@dataclass
class DNSRecordResult:
    hostname: str
    resolved: bool
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    canonical_name: str | None = None
    error: str | None = None


def _resolve_sync(hostname: str) -> DNSRecordResult:
    ipv4: list[str] = []
    ipv6: list[str] = []
    cname: str | None = None
    try:
        cname_info = socket.getfqdn(hostname)
        if cname_info and cname_info.lower() != hostname.lower():
            cname = cname_info
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        for family, _, _, _, sockaddr in infos:
            ip = sockaddr[0]
            if family == socket.AF_INET and ip not in ipv4:
                ipv4.append(ip)
            elif family == socket.AF_INET6 and ip not in ipv6:
                ipv6.append(ip)
        return DNSRecordResult(
            hostname=hostname,
            resolved=bool(ipv4 or ipv6),
            ipv4=ipv4,
            ipv6=ipv6,
            canonical_name=cname,
        )
    except socket.gaierror as exc:
        return DNSRecordResult(hostname=hostname, resolved=False, error=str(exc))
    except Exception as exc:
        return DNSRecordResult(hostname=hostname, resolved=False, error=type(exc).__name__)


async def resolve_hostnames(
    hostnames: list[str],
    timeout_per_host: float = 4.0,
    max_hosts: int = 25,
) -> list[DNSRecordResult]:
    """Resolve up to `max_hosts` unique hostnames safely with bounded timeouts."""
    unique: list[str] = []
    seen: set[str] = set()
    for h in hostnames:
        norm = (h or "").strip().lower().rstrip(".")
        if norm and norm not in seen:
            seen.add(norm)
            unique.append(norm)
        if len(unique) >= max_hosts:
            break

    results: list[DNSRecordResult] = []
    for host in unique:
        try:
            res = await asyncio.wait_for(asyncio.to_thread(_resolve_sync, host), timeout=timeout_per_host)
        except asyncio.TimeoutError:
            res = DNSRecordResult(hostname=host, resolved=False, error="DNS resolution timed out")
        results.append(res)
    return results
