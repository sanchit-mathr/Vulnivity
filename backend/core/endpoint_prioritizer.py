"""Deterministic, explainable endpoint classification and exposure/risk prioritization."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from backend.database.models import PriorityTier

_STATIC_EXT_RE = re.compile(
    r"\.(?:css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|webp|avif|bmp|mp4|mp3)$", re.I
)
_MAP_EXT_RE = re.compile(r"\.(?:js|css)\.map$", re.I)
_API_RE = re.compile(
    r"(?:^|/)(?:api|v[1-9]\d*|graphql|rest|swagger\.json|openapi\.json|api-docs)(?:/|$|\?)", re.I
)
_ADMIN_RE = re.compile(
    r"(?:^|/)(?:admin|administrator|manage|management|console|actuator|debug|trace|\.git|\.env|phpinfo)(?:/|$|\?|\.)",
    re.I,
)
_AUTH_RE = re.compile(
    r"(?:^|/)(?:login|signin|sign-in|logout|oauth|token|auth|mfa|2fa|reset[-_]?password|forgot|signup|register)(?:/|$|\?)",
    re.I,
)
_FILE_RE = re.compile(
    r"(?:^|/)(?:upload|download|export|import|attachment|files?|media|backup)(?:/|$|\?)", re.I
)
_PII_RE = re.compile(
    r"(?:^|/)(?:billing|checkout|payment|invoice|account|profile|users?|orders?|wallet)(?:/|$|\?)",
    re.I,
)
_LOGIN_REDIRECT_RE = re.compile(r"(?:^|/)(?:login|signin|sign-in|auth|sso|oauth)(?:/|$|\?)", re.I)
_PATH_PARAM_RE = re.compile(r"\{([a-zA-Z0-9_.-]+)\}")

_EXACT_IDOR_NAMES = frozenset({
    "id", "uuid", "uid", "userid", "accountid", "orderid", "docid", "invoiceid", "profileid",
})
_EXACT_INJECTION_NAMES = frozenset({"q", "sql", "cmd", "exec", "eval", "expr", "xml", "xsl"})

_HIGH_RISK_TAGS = frozenset({"auth_param", "ssrf_candidate", "file_param", "injection_candidate"})
_MED_RISK_TAGS = frozenset({"idor_candidate", "redirect_candidate"})


@dataclass
class EndpointAssessment:
    endpoint_category: str
    parameter_metadata: list[dict[str, Any]]
    priority_score: int
    priority_tier: str
    priority_reasons: list[dict[str, Any]] = field(default_factory=list)
    is_api: bool = False
    is_form: bool = False
    has_params: bool = False
    authentication_required: bool | None = None
    auth_inference_source: str | None = None


def tag_parameter_name(name: str) -> list[str]:
    """Return risk tags derived strictly from the parameter name (never its value)."""
    nl = (name or "").strip().lower()
    if not nl:
        return []
    tags: list[str] = []
    if any(
        tok in nl
        for tok in ("password", "passwd", "token", "otp", "mfa", "reset", "jwt", "session", "api_key", "role", "is_admin")
    ):
        tags.append("auth_param")
    if any(tok in nl for tok in ("redirect", "next", "return", "goto", "continue", "dest")):
        tags.append("redirect_candidate")
    if any(
        tok in nl
        for tok in ("url", "uri", "callback", "webhook", "fetch", "proxy", "host", "endpoint", "target")
    ):
        tags.append("ssrf_candidate")
    if nl in _EXACT_IDOR_NAMES or nl.endswith("_id"):
        tags.append("idor_candidate")
    if any(
        tok in nl
        for tok in ("file", "filename", "path", "filepath", "dir", "download", "upload", "template", "include")
    ):
        tags.append("file_param")
    if nl in _EXACT_INJECTION_NAMES or any(
        tok in nl for tok in ("query", "search", "filter", "sort", "order")
    ):
        tags.append("injection_candidate")
    return tags


def build_parameter_metadata(
    param_names: list[str] | dict[str, Any] | None,
    *,
    default_location: str = "query",
    existing_metadata: list[dict[str, Any]] | None = None,
    path_template: str | None = None,
) -> list[dict[str, Any]]:
    """
    Build or merge keys-only parameter metadata entries.
    Each entry: {"name": str, "locations": [str], "risk_tags": [str]}.
    Values are NEVER stored.
    """
    by_name: dict[str, dict[str, Any]] = {}
    for entry in existing_metadata or []:
        if not isinstance(entry, dict):
            continue
        pname = str(entry.get("name") or "").strip()
        if not pname:
            continue
        locs = sorted({str(loc) for loc in (entry.get("locations") or []) if loc})
        rtags = sorted(set(tag_parameter_name(pname)) | {str(t) for t in (entry.get("risk_tags") or []) if t})
        by_name[pname] = {"name": pname, "locations": locs, "risk_tags": rtags}

    raw_names: list[str]
    if isinstance(param_names, dict):
        raw_names = [str(k) for k in param_names if k]
    else:
        raw_names = [str(k) for k in (param_names or []) if k]

    for raw_name in raw_names:
        pname = raw_name.strip()
        if not pname:
            continue
        if pname not in by_name:
            by_name[pname] = {
                "name": pname,
                "locations": [default_location],
                "risk_tags": tag_parameter_name(pname),
            }
        elif default_location not in by_name[pname]["locations"]:
            by_name[pname]["locations"].append(default_location)
            by_name[pname]["locations"].sort()

    if path_template:
        for match in _PATH_PARAM_RE.findall(path_template):
            pname = match.strip()
            if not pname:
                continue
            if pname not in by_name:
                by_name[pname] = {
                    "name": pname,
                    "locations": ["path"],
                    "risk_tags": tag_parameter_name(pname),
                }
            elif "path" not in by_name[pname]["locations"]:
                by_name[pname]["locations"].append("path")
                by_name[pname]["locations"].sort()

    return [by_name[k] for k in sorted(by_name)]


def infer_auth_boundary(
    status_code: int | None,
    *,
    redirect_location: str | None = None,
    openapi_has_security: bool = False,
    existing_required: bool | None = None,
    existing_source: str | None = None,
) -> tuple[bool | None, str | None]:
    """Cautiously infer authentication requirements without assuming 200 == unauthenticated."""
    if status_code == 401:
        return True, "status_401"
    if status_code == 403:
        return True, "status_403"
    if status_code in (301, 302, 303, 307, 308) and redirect_location:
        loc_path = urlparse(redirect_location).path or redirect_location
        if _LOGIN_REDIRECT_RE.search(loc_path):
            return True, "login_redirect"
    if openapi_has_security:
        return True, "openapi_security"
    if existing_required is not None:
        return existing_required, existing_source
    return None, existing_source or "unverified"


def prioritize_endpoint(
    *,
    method: str,
    path: str,
    parameter_metadata: list[dict[str, Any]] | None = None,
    discovery_sources: list[str] | None = None,
    status_code: int | None = None,
    asset_exposure_score: int = 0,
    is_primary_asset: bool = True,
    authentication_required: bool | None = None,
    auth_inference_source: str | None = None,
    is_form_hint: bool = False,
    is_api_hint: bool = False,
) -> EndpointAssessment:
    """Compute deterministic category, risk tier, and explainable priority breakdown (0-100)."""
    norm_method = (method or "GET").upper()
    norm_path = path or "/"
    sources = [str(s).lower() for s in (discovery_sources or []) if s]
    source_set = set(sources)
    pmeta = list(parameter_metadata or [])
    tags_seen: set[str] = set()
    for item in pmeta:
        for t in item.get("risk_tags") or []:
            tags_seen.add(str(t))

    is_api = (
        is_api_hint
        or bool(_API_RE.search(norm_path))
        or bool(source_set & {"openapi", "api_discovery", "js_api_pattern"})
    )
    is_form = is_form_hint or ("html_form" in source_set)
    has_params = bool(pmeta)

    if _MAP_EXT_RE.search(norm_path):
        category = "source_map"
    elif _ADMIN_RE.search(norm_path):
        category = "admin"
    elif _AUTH_RE.search(norm_path):
        category = "auth"
    elif _FILE_RE.search(norm_path):
        category = "file_ops"
    elif _PII_RE.search(norm_path):
        category = "payment_pii"
    elif is_api:
        category = "api"
    elif _STATIC_EXT_RE.search(norm_path):
        category = "static_asset"
    elif is_form:
        category = "dynamic_form"
    elif tags_seen & {"redirect_candidate", "ssrf_candidate"}:
        category = "redirect_ssrf"
    elif "injection_candidate" in tags_seen:
        category = "injection_sink"
    else:
        category = "general"

    score = 0
    reasons: list[dict[str, Any]] = []

    def add(factor: str, weight: int, reason: str) -> None:
        nonlocal score
        score += weight
        reasons.append({"factor": factor, "weight": weight, "reason": reason})

    if norm_method in ("POST", "PUT", "PATCH", "DELETE"):
        add("http_method", 15, f"State-changing HTTP method ({norm_method})")

    if _ADMIN_RE.search(norm_path):
        add("category_admin", 30, "Administrative, debug, or configuration-exposure path")
    elif _AUTH_RE.search(norm_path):
        add("category_auth", 25, "Authentication or session lifecycle path")
    elif _FILE_RE.search(norm_path):
        add("category_file_ops", 22, "File upload, download, import, or export path")
    elif _PII_RE.search(norm_path):
        add("category_payment_pii", 20, "Account, billing, or user-data path")
    elif _MAP_EXT_RE.search(norm_path):
        add("category_source_map", 15, "Source map exposes client-side source")

    if is_api:
        add("category_api", 15, "Structured API surface")

    param_score = 0
    high_tags = sorted(tags_seen & _HIGH_RISK_TAGS)
    med_tags = sorted(tags_seen & _MED_RISK_TAGS)
    if high_tags:
        w = min(25, 15 * len(high_tags))
        param_score += w
        add("param_high_risk", w, f"High-risk parameter tags: {', '.join(high_tags)}")
    if med_tags and param_score < 25:
        w = min(25 - param_score, 10 * len(med_tags))
        param_score += w
        add("param_medium_risk", w, f"Medium-risk parameter tags: {', '.join(med_tags)}")
    if has_params and param_score == 0:
        add("has_params", 5, "Accepts user-controlled parameters")

    if is_form:
        add("source_form", 8, "Discovered interactive HTML form")
    if source_set & {"openapi", "api_discovery"}:
        add("source_api_spec", 10, "Exposed API specification or GraphQL endpoint")
    if "js_api_pattern" in source_set:
        add("source_js_api", 8, "API route extracted from JavaScript")
    if "robots.txt" in source_set:
        add("source_robots", 8, "Path referenced in robots.txt")

    if status_code in (401, 403):
        add("status_auth_boundary", 12, f"Protected boundary (HTTP {status_code})")
    elif status_code == 500:
        add("status_server_error", 10, "Server error response (HTTP 500)")
    elif status_code in (200, 201, 204, 302, 405):
        add("status_live", 5, f"Live response (HTTP {status_code})")
    elif status_code in (404, 410) and category not in ("admin", "source_map") and "robots.txt" not in source_set:
        add("status_not_found", -15, f"Not found response (HTTP {status_code})")

    if asset_exposure_score >= 60 or not is_primary_asset:
        add("asset_exposure", 5, "Secondary or high-exposure host")

    if category == "static_asset" and score > 15:
        add("static_cap", 15 - score, "Static asset priority capped at 15")

    score = max(0, min(100, score))
    if score >= 80:
        tier = PriorityTier.CRITICAL.value
    elif score >= 60:
        tier = PriorityTier.HIGH.value
    elif score >= 35:
        tier = PriorityTier.MEDIUM.value
    else:
        tier = PriorityTier.LOW.value

    return EndpointAssessment(
        endpoint_category=category,
        parameter_metadata=pmeta,
        priority_score=score,
        priority_tier=tier,
        priority_reasons=reasons,
        is_api=is_api,
        is_form=is_form,
        has_params=has_params,
        authentication_required=authentication_required,
        auth_inference_source=auth_inference_source,
    )
