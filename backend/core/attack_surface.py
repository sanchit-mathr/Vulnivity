"""Canonical attack surface normalization, scope classification, and multi-asset budgeting helpers."""

from __future__ import annotations

import ipaddress
import posixpath
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from backend.core.scope_manager import ScopeManager
from backend.database.models import AssetScopeStatus

CONFIDENCE_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3}

_TECH_ALIASES: dict[str, str] = {
    "nodejs": "node.js",
    "node": "node.js",
    "microsoft-iis": "iis",
    "expressjs": "express",
    "vuejs": "vue.js",
    "nextjs": "next.js",
    "reactjs": "react",
    "postgres": "postgresql",
    "postgresql": "postgresql",
    "apache http server": "apache",
    "httpd": "apache",
}

_PROTECTED_SCOPE_STATUSES = frozenset({
    AssetScopeStatus.PROMOTED.value,
    AssetScopeStatus.EXCLUDED.value,
    AssetScopeStatus.REJECTED.value,
})

_ENDPOINT_TECH_SIGNATURES: tuple[tuple[re.Pattern[str], str, str, str, str], ...] = (
    (re.compile(r"(?:^|/)graphql(?:/|$|\?)", re.I), "GraphQL", "API", "path_signature", "medium"),
    (re.compile(r"(?:^|/)(?:openapi|swagger)\.json(?:\?|$)", re.I), "OpenAPI", "API", "api_spec", "high"),
    (re.compile(r"(?:^|/)(?:wp-login\.php|wp-admin|wp-json)(?:/|$|\?)", re.I), "WordPress", "CMS", "path_signature", "medium"),
    (re.compile(r"(?:^|/)actuator(?:/|$|\?)", re.I), "Spring Boot Actuator", "Framework", "path_signature", "medium"),
    (re.compile(r"jquery(?:[-.]\d+(?:\.\d+)*)?(?:\.min)?\.js(?:\?|$)", re.I), "jQuery", "JavaScript Library", "js_bundle", "high"),
    (re.compile(r"(?:^|/)(?:swagger-ui|api-docs)(?:/|$|\?)", re.I), "Swagger UI", "API", "path_signature", "medium"),
    (re.compile(r"(?:^|/)(?:adminer|phpmyadmin)(?:\.php)?(?:/|$|\?)", re.I), "phpMyAdmin", "Database Tool", "path_signature", "low"),
)

_HIGH_VALUE_HOST_RE = re.compile(
    r"(?:^|[.-])(admin|api|staging|dev|internal|test|beta|portal|auth|sso|vpn|jenkins|grafana|gitlab|ops)(?:[.-]|$)",
    re.I,
)


def normalize_host(raw: str | None) -> str:
    """Normalize a hostname or IP literal to lowercase IDNA/canonical IP form."""
    host = (raw or "").strip().lower().rstrip(".")
    if not host:
        return ""
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        try:
            return host.encode("idna").decode("ascii").lower()
        except Exception:
            return host


def format_authority(host: str, scheme: str, port: int | None) -> str:
    """Format host[:port], omitting default ports 80 (http) and 443 (https)."""
    rendered = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        return f"{rendered}:{port}"
    return rendered


def canonical_http_origin(raw_url: str) -> tuple[str, str, int, str] | None:
    """Return (scheme, normalized_host, effective_port, origin_url) or None if invalid."""
    try:
        parsed = urlsplit((raw_url or "").strip())
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    host = normalize_host(parsed.hostname)
    if not host:
        return None
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    origin = f"{scheme}://{format_authority(host, scheme, effective_port)}"
    return scheme, host, effective_port, origin


def canonical_asset_identity(
    asset_type: str,
    asset_value: str,
) -> tuple[str, str | None, int | None, str | None, str]:
    """
    Compute (canonical_key, host, port, scheme, display_value) for an asset.
    """
    val = (asset_value or "").strip()
    atype = (asset_type or "").strip().lower()
    if atype == "http_service":
        origin_info = canonical_http_origin(val)
        if origin_info is not None:
            scheme, host, port, origin = origin_info
            return f"http_service:{origin}", host, port, scheme, origin
    elif atype == "subdomain":
        host = normalize_host(val)
        if host:
            return f"subdomain:{host}", host, None, None, host
    elif atype == "network_service":
        m = re.match(r"^\[?([^\]]+)\]?:(\d+)/([a-zA-Z0-9]+)$", val)
        if m:
            host = normalize_host(m.group(1))
            port = int(m.group(2))
            proto = m.group(3).lower()
            rendered_host = f"[{host}]" if ":" in host else host
            rendered = f"{rendered_host}:{port}/{proto}"
            return f"network_service:{rendered}", host, port, proto, rendered
    return f"{atype or 'asset'}:{val.lower()}", None, None, None, val


def canonical_endpoint_url(raw_url: str) -> tuple[str, str, str | None, list[str]]:
    """
    Normalize an endpoint URL for deduplication without storing parameter values.

    Returns (canonical_url, normalized_path, origin_or_none, sorted_query_keys).
    """
    try:
        parsed = urlsplit((raw_url or "").strip())
        port = parsed.port
    except ValueError:
        return raw_url, raw_url, None, []
    scheme = parsed.scheme.lower()
    host = normalize_host(parsed.hostname)
    if scheme not in ("http", "https") or not host:
        return raw_url, raw_url, None, []
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    authority = format_authority(host, scheme, effective_port)
    origin = f"{scheme}://{authority}"
    raw_path = parsed.path or "/"
    norm_path = posixpath.normpath(raw_path)
    if not norm_path.startswith("/"):
        norm_path = "/" + norm_path
    if raw_path.endswith("/") and norm_path != "/":
        norm_path += "/"
    query_keys = sorted({k for k, _ in parse_qsl(parsed.query, keep_blank_values=True) if k})
    query = "&".join(f"{k}=" for k in query_keys)
    canonical = urlunsplit((scheme, authority, norm_path, query, ""))
    return canonical, norm_path, origin, query_keys


def normalize_technology_name(name: str) -> str:
    """Normalize technology name with small canonical alias map."""
    cleaned = (name or "").strip().lower()
    return _TECH_ALIASES.get(cleaned, cleaned)


def merge_string_list(existing: Iterable[str] | None, new_value: str | Iterable[str] | None) -> list[str]:
    """Append unique non-empty strings while preserving insertion order."""
    out: list[str] = []
    seen: set[str] = set()
    for item in existing or []:
        s = str(item).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    if isinstance(new_value, str):
        items: Iterable[str] = [new_value]
    elif new_value is None:
        items = []
    else:
        items = new_value
    for item in items:
        s = str(item).strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def upgrade_confidence(current: str | None, candidate: str | None) -> str | None:
    """Upgrade confidence only upward (low < medium < high)."""
    cur = (current or "").strip().lower() or None
    cand = (candidate or "").strip().lower() or None
    if cand is None:
        return cur
    if cur is None:
        return cand
    return cand if CONFIDENCE_RANK.get(cand, 0) > CONFIDENCE_RANK.get(cur, 0) else cur


def classify_asset_scope(
    asset_type: str,
    asset_value: str,
    scope_manager: ScopeManager,
    *,
    is_primary: bool = False,
    existing_status: str | None = None,
) -> str:
    """
    Classify an asset's scope_status against current ScopeManager rules.
    Never downgrades explicit operator decisions (promoted, excluded, rejected)
    during automated re-discovery.
    """
    if existing_status is not None and existing_status in _PROTECTED_SCOPE_STATUSES:
        return existing_status

    atype = (asset_type or "").lower()
    if atype == "http_service":
        test_url = asset_value
    elif atype == "subdomain":
        host = normalize_host(asset_value)
        test_url = f"https://{host}/" if host else asset_value
    elif atype == "network_service":
        _, net_host, port, _, _ = canonical_asset_identity(atype, asset_value)
        if not net_host:
            return AssetScopeStatus.CANDIDATE.value
        scheme = "https" if port in (443, 8443) else "http"
        rendered_host = f"[{net_host}]" if ":" in net_host else net_host
        test_url = f"{scheme}://{rendered_host}/"
    else:
        return AssetScopeStatus.CANDIDATE.value

    if _is_explicitly_excluded(test_url, scope_manager):
        return AssetScopeStatus.EXCLUDED.value
    if scope_manager.is_in_scope(test_url):
        return AssetScopeStatus.IN_SCOPE.value
    if is_primary:
        return AssetScopeStatus.IN_SCOPE.value
    return AssetScopeStatus.CANDIDATE.value


def _is_explicitly_excluded(url: str, scope_manager: ScopeManager) -> bool:
    """Return True if url matches an explicit exclusion rule in ScopeManager."""
    try:
        scope_manager.validate_url(url)
        return False
    except Exception as exc:
        msg = str(exc).lower()
        return "excluded from scope" in msg


def is_scannable_scope_status(scope_status: str | None) -> bool:
    """Only in_scope and explicitly promoted assets may be probed or scanned."""
    return (scope_status or "") in {
        AssetScopeStatus.IN_SCOPE.value,
        AssetScopeStatus.PROMOTED.value,
    }


def compute_asset_exposure_score(
    *,
    asset_type: str,
    host: str | None = None,
    port: int | None = None,
    scheme: str | None = None,
    scope_status: str | None = None,
    reachable: bool | None = None,
    status_code: int | None = None,
    linked_network_ports: int = 0,
) -> int:
    """Compute deterministic host/asset exposure score in [0, 100]."""
    score = 0
    if asset_type == "http_service":
        if reachable is not False:
            score += 25
        if port is not None and port not in (80, 443):
            score += 15
        if (scheme or "").lower() == "http":
            score += 15
        if status_code in (200, 401, 403):
            score += 10
    elif asset_type == "network_service":
        score += 15
    if host and _HIGH_VALUE_HOST_RE.search(host):
        score += 20
    if scope_status == AssetScopeStatus.PROMOTED.value:
        score += 10
    if linked_network_ports > 0:
        score += min(15, linked_network_ports * 5)
    return max(0, min(100, score))


def infer_endpoint_technologies(
    path: str,
    url: str,
    content_type: str | None = None,
    discovery_source: str | None = None,
) -> list[dict[str, str]]:
    """Infer unmistakable endpoint-specific technology hints for endpoint_technologies links."""
    haystack = f"{path or ''} {url or ''}"
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for pattern, name, category, source, confidence in _ENDPOINT_TECH_SIGNATURES:
        if pattern.search(haystack):
            norm = normalize_technology_name(name)
            if norm not in seen:
                seen.add(norm)
                found.append({
                    "name": name,
                    "category": category,
                    "detection_source": source,
                    "confidence": confidence,
                    "evidence": f"Endpoint pattern matched on {path or '/'}",
                })
    if (discovery_source or "").lower() == "openapi" and "openapi" not in seen:
        found.append({
            "name": "OpenAPI",
            "category": "API",
            "detection_source": "api_spec",
            "confidence": "high",
            "evidence": f"Operation parsed from API spec at {path or '/'}",
        })
    if content_type and "application/graphql" in content_type.lower() and "graphql" not in seen:
        found.append({
            "name": "GraphQL",
            "category": "API",
            "detection_source": "endpoint_header",
            "confidence": "high",
            "evidence": f"Content-Type: {content_type[:100]}",
        })
    return found


@dataclass
class RequestBudget:
    """Shared request budget tracker enforced across multi-asset execution."""

    limit: int
    used: int = 0

    @property
    def remaining(self) -> int:
        if self.limit <= 0:
            return 10**9
        return max(0, self.limit - self.used)

    def try_consume(self, count: int = 1) -> bool:
        if count <= 0:
            return True
        if self.limit <= 0:
            self.used += count
            return True
        if self.used + count > self.limit:
            return False
        self.used += count
        return True

    def as_dict(self) -> dict[str, int]:
        return {"limit": self.limit, "used": self.used, "remaining": self.remaining}


def select_bounded_http_assets(
    assets: list[Any],
    *,
    max_secondary: int,
) -> tuple[list[Any], list[Any]]:
    """
    Partition http_service assets into (planned, skipped_by_cap).

    Guarantees:
    - Primary target runs FIRST.
    - Only in_scope or promoted reachable (or reachability-unknown primary) assets qualify.
    - Secondary assets sorted deterministically by exposure_score DESC, canonical_key ASC.
    - Candidate / excluded / rejected / out_of_scope assets are never included in planned.
    """
    primary: list[Any] = []
    secondary: list[Any] = []

    for asset in assets:
        if getattr(asset, "asset_type", "") != "http_service":
            continue
        if not is_scannable_scope_status(getattr(asset, "scope_status", None)):
            continue
        if getattr(asset, "is_primary", False):
            primary.append(asset)
        elif getattr(asset, "reachable", None) is not False:
            secondary.append(asset)

    secondary.sort(
        key=lambda a: (
            -int(getattr(a, "exposure_score", 0) or 0),
            str(getattr(a, "canonical_key", None) or getattr(a, "asset_value", "")),
        )
    )
    cap = max(0, int(max_secondary))
    planned = primary + secondary[:cap]
    skipped = secondary[cap:]
    return planned, skipped
