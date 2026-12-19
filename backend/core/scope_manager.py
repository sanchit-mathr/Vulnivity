"""
Scope manager — validates whether a URL/host/IP is within an assessment's authorized scope.
Every scanner adapter MUST call this before executing any network request.
"""

import ipaddress
import logging
import posixpath
from urllib.parse import unquote, urlsplit

logger = logging.getLogger("Vulnivity.core.scope_manager")


class ScopeValidationError(Exception):
    """Raised when a target fails scope validation."""
    pass


class ScopeManager:
    """
    Validates targets against an assessment's authorized scope entries.

    Scope entries come from the database ScopeEntry records.
    An immutable snapshot is used per assessment so scope cannot be changed mid-scan.
    """

    def __init__(self, scope_entries: list[dict]) -> None:
        self._allowed_domains: list[str] = []
        self._allowed_hosts: list[str] = []
        self._allowed_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        self._allowed_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._allowed_paths: list[str] = []
        self._excluded_hosts: set[str] = set()
        self._excluded_paths: list[str] = []

        for entry in scope_entries:
            scope_type = entry.get("scope_type", "")
            value = entry.get("scope_value", "").strip()
            is_allowed = entry.get("is_allowed", True)

            if not value:
                continue

            if scope_type == "exclusion" or not is_allowed:
                if value.startswith("/"):
                    self._excluded_paths.append(value)
                else:
                    self._excluded_hosts.add(value.lower().rstrip("."))
                continue

            if scope_type == "domain":
                self._allowed_domains.append(value.lower())
            elif scope_type == "hostname":
                self._allowed_hosts.append(value.lower())
            elif scope_type == "ip_address":
                try:
                    self._allowed_ips.append(ipaddress.ip_address(value))
                except ValueError:
                    logger.warning("Invalid IP address in scope: %s", value)
            elif scope_type == "cidr":
                try:
                    self._allowed_cidrs.append(ipaddress.ip_network(value, strict=False))
                except ValueError:
                    logger.warning("Invalid CIDR in scope: %s", value)
            elif scope_type == "url_path":
                self._allowed_paths.append(value)

    def validate_url(self, url: str) -> None:
        """
        Raise ScopeValidationError if the URL is not within the authorized scope.
        This checks scheme, hostname, and path exclusions.
        """
        try:
            parsed = urlsplit(url.strip())
            _ = parsed.port
        except ValueError as exc:
            raise ScopeValidationError("Malformed URL") from exc
        if parsed.username is not None or "\\" in url or any(c.isspace() for c in url):
            raise ScopeValidationError("Invalid URL or embedded credentials")

        # Scheme validation
        if parsed.scheme not in ("http", "https"):
            raise ScopeValidationError(
                f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are permitted."
            )

        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname:
            raise ScopeValidationError(f"Could not extract hostname from URL: {url}")

        # Check exclusions first
        if hostname in self._excluded_hosts:
            raise ScopeValidationError(f"Host '{hostname}' is explicitly excluded from scope.")

        # Path exclusions
        path = parsed.path or "/"
        decoded = unquote(path)
        if "%" in decoded or "\\" in decoded or ".." in decoded.split("/") or "//" in decoded:
            raise ScopeValidationError("Ambiguous URL path")
        path = posixpath.normpath(decoded) + ("/" if decoded.endswith("/") and decoded != "/" else "")
        if self._allowed_paths and not any(path.startswith(prefix) for prefix in self._allowed_paths):
            raise ScopeValidationError("Path outside authorized scope")
        for excl_path in self._excluded_paths:
            if path.startswith(excl_path):
                raise ScopeValidationError(
                    f"Path '{path}' is excluded from scope (matches '{excl_path}')."
                )

        # Allowed domain suffix check
        for domain in self._allowed_domains:
            if hostname == domain or hostname.endswith("." + domain):
                return  # Authorized

        # Exact hostname check
        if hostname in self._allowed_hosts:
            return  # Authorized

        # DNS aliases never inherit authorization from a shared IP.
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            address = None
        if address is not None and (address in self._allowed_ips or any(
            address in network for network in self._allowed_cidrs
        )):
            return

        raise ScopeValidationError(
            f"Host '{hostname}' is not in the authorized scope for this assessment."
        )

    def is_in_scope(self, url: str) -> bool:
        """Return True if the URL is within scope, False otherwise."""
        try:
            self.validate_url(url)
            return True
        except ScopeValidationError:
            return False

    @classmethod
    def from_assessment(cls, assessment_scope_entries: list) -> "ScopeManager":
        """Build a ScopeManager from SQLAlchemy ScopeEntry ORM objects."""
        entries = [
            {
                "scope_type": e.scope_type,
                "scope_value": e.scope_value,
                "is_allowed": e.is_allowed,
            }
            for e in assessment_scope_entries
        ]
        return cls(entries)
