"""
Target validator — validates a URL is well-formed, reachable, and within scope
before any scanner is allowed to send requests to it.

This module is the gatekeeper called by the orchestrator at the start of every phase.
"""

import ipaddress
import logging
import socket
from dataclasses import dataclass, field
from urllib.parse import urlparse

logger = logging.getLogger("Vulnivity.core.target_validator")

# Private / loopback / link-local ranges that require explicit scope inclusion
_PRIVATE_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

# Cloud metadata endpoints — block by default, never allow redirect to these
_METADATA_HOSTS = {
    "169.254.169.254",  # AWS / GCP / Azure IMDS
    "metadata.google.internal",
    "169.254.170.2",    # ECS task metadata
}


@dataclass
class ValidationResult:
    valid: bool
    target_url: str
    hostname: str = ""
    resolved_ip: str = ""
    is_private: bool = False
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def add_error(self, msg: str) -> None:
        self.errors.append(msg)
        self.valid = False

    def add_warning(self, msg: str) -> None:
        self.warnings.append(msg)


class TargetValidator:
    """
    Validates a target URL before any network activity begins.
    Does NOT perform scope checking — that is ScopeManager's job.
    This validator checks the URL structure and DNS resolution.
    """

    def validate(self, url: str) -> ValidationResult:
        result = ValidationResult(valid=True, target_url=url.strip())

        # --- Scheme ---
        parsed = urlparse(result.target_url)
        if parsed.scheme not in ("http", "https"):
            result.add_error(
                f"Unsupported scheme '{parsed.scheme}'. Only http and https are permitted."
            )
            return result

        # --- Hostname ---
        hostname = parsed.hostname or ""
        if not hostname:
            result.add_error("No hostname found in URL.")
            return result
        result.hostname = hostname.lower()

        # Block cloud metadata endpoints
        if result.hostname in _METADATA_HOSTS:
            result.add_error(
                f"Access to cloud metadata endpoint '{hostname}' is blocked."
            )
            return result

        # --- Port ---
        port = parsed.port
        if port is not None and port not in range(1, 65536):
            result.add_error(f"Invalid port number: {port}")
            return result

        # --- DNS resolution ---
        try:
            resolved = socket.getaddrinfo(hostname, None)
            if not resolved:
                result.add_error(f"Could not resolve hostname '{hostname}'.")
                return result
            # Take the first IPv4/IPv6 address
            ip_str = resolved[0][4][0]
            result.resolved_ip = ip_str

            try:
                ip_obj = ipaddress.ip_address(ip_str)
                # Check if it resolves to a private range
                for private_range in _PRIVATE_RANGES:
                    if ip_obj in private_range:
                        result.is_private = True
                        result.add_warning(
                            f"'{hostname}' resolves to private address {ip_str}. "
                            "Ensure this is explicitly included in the assessment scope."
                        )
                        break
                # Block metadata IPs directly
                if ip_str in _METADATA_HOSTS:
                    result.add_error(
                        f"Hostname resolves to a cloud metadata IP ({ip_str}). Blocked."
                    )
                    return result
            except ValueError:
                result.add_warning(f"Could not parse resolved IP '{ip_str}' for range check.")

        except socket.gaierror as exc:
            result.add_error(f"DNS resolution failed for '{hostname}': {exc}")
            return result
        except OSError as exc:
            result.add_error(f"Network error during validation: {exc}")
            return result

        logger.debug(
            "Target validated: %s → %s (private=%s)",
            hostname,
            result.resolved_ip,
            result.is_private,
        )
        return result
