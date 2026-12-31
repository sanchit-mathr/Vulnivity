"""Canonical attack surface model, FK constraints, scope status, and prioritization fields."""

from __future__ import annotations

import ipaddress
import json
import posixpath
import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import sqlalchemy as sa
from alembic import op

revision = "d4f8a1b2c3e4"
down_revision = "c3e402ab172d"
branch_labels = None
depends_on = None

_TECH_ALIASES = {
    "nodejs": "node.js",
    "node": "node.js",
    "microsoft-iis": "iis",
    "expressjs": "express",
    "vuejs": "vue.js",
    "nextjs": "next.js",
    "reactjs": "react",
    "postgresql": "postgresql",
    "postgres": "postgresql",
}

_STATIC_EXT_RE = re.compile(r"\.(?:css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|webp|avif|bmp|mp4|mp3)$", re.I)
_MAP_EXT_RE = re.compile(r"\.(?:js|css)\.map$", re.I)
_API_RE = re.compile(r"(?:^|/)(?:api|v[1-9]\d*|graphql|rest|swagger\.json|openapi\.json|api-docs)(?:/|$|\?)", re.I)
_ADMIN_RE = re.compile(r"(?:^|/)(?:admin|administrator|manage|management|console|actuator|debug|trace|\.git|\.env|phpinfo)(?:/|$|\?|\.)", re.I)
_AUTH_RE = re.compile(r"(?:^|/)(?:login|signin|sign-in|logout|oauth|token|auth|mfa|2fa|reset[-_]?password|forgot|signup|register)(?:/|$|\?)", re.I)
_FILE_RE = re.compile(r"(?:^|/)(?:upload|download|export|import|attachment|files?|media|backup)(?:/|$|\?)", re.I)
_PII_RE = re.compile(r"(?:^|/)(?:billing|checkout|payment|invoice|account|profile|users?|orders?|wallet)(?:/|$|\?)", re.I)
_HIGH_VALUE_HOST_RE = re.compile(
    r"(?:^|[.-])(admin|api|staging|dev|internal|test|beta|portal|auth|sso|vpn|jenkins|grafana|gitlab|ops)(?:[.-]|$)",
    re.I,
)


def _norm_host(raw: str | None) -> str:
    host = (raw or "").strip().lower().rstrip(".")
    if not host:
        return ""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        try:
            return host.encode("idna").decode("ascii").lower()
        except Exception:
            return host


def _format_authority(host: str, scheme: str, port: int | None) -> str:
    rendered = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        return f"{rendered}:{port}"
    return rendered


def _canon_http_origin(raw_url: str) -> tuple[str, str, int | None, str] | None:
    try:
        parsed = urlsplit((raw_url or "").strip())
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    host = _norm_host(parsed.hostname)
    if not host:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    origin = f"{scheme}://{_format_authority(host, scheme, port)}"
    return scheme, host, port, origin


def _canon_asset(asset_type: str, asset_value: str) -> tuple[str, str | None, int | None, str | None]:
    val = (asset_value or "").strip()
    atype = (asset_type or "").strip().lower()
    if atype == "http_service":
        origin_info = _canon_http_origin(val)
        if origin_info:
            scheme, host, port, origin = origin_info
            return f"http_service:{origin}", host, port, scheme
    elif atype == "subdomain":
        host = _norm_host(val)
        if host:
            return f"subdomain:{host}", host, None, None
    elif atype == "network_service":
        m = re.match(r"^\[?([^\]]+)\]?:(\d+)/([a-zA-Z0-9]+)$", val)
        if m:
            host = _norm_host(m.group(1))
            port = int(m.group(2))
            proto = m.group(3).lower()
            return f"network_service:{host}:{port}/{proto}", host, port, proto
    return f"{atype or 'asset'}:{val.lower()}", None, None, None


def _canon_url(raw_url: str) -> tuple[str, str, str | None]:
    try:
        parsed = urlsplit((raw_url or "").strip())
        port = parsed.port
    except ValueError:
        return raw_url, raw_url, None
    scheme = parsed.scheme.lower()
    host = _norm_host(parsed.hostname)
    if scheme not in ("http", "https") or not host:
        return raw_url, raw_url, None
    authority = _format_authority(host, scheme, port)
    origin = f"{scheme}://{authority}"
    raw_path = parsed.path or "/"
    norm = posixpath.normpath(raw_path)
    if not norm.startswith("/"):
        norm = "/" + norm
    if raw_path.endswith("/") and norm != "/":
        norm += "/"
    keys = sorted({k for k, _ in parse_qsl(parsed.query, keep_blank_values=True) if k})
    query = "&".join(f"{k}=" for k in keys)
    return urlunsplit((scheme, authority, norm, query, "")), norm, origin


def _scope_match(url_or_host: str, entries: list[dict], is_host_only: bool = False) -> str:
    candidate_url = url_or_host if not is_host_only else f"https://{url_or_host}/"
    try:
        parsed = urlsplit(candidate_url)
    except ValueError:
        return "candidate"
    host = _norm_host(parsed.hostname)
    path = parsed.path or "/"
    if not host:
        return "candidate"

    excluded_hosts: set[str] = set()
    excluded_paths: list[str] = []
    allowed_domains: list[str] = []
    allowed_hosts: set[str] = set()
    allowed_ips: set[str] = set()
    allowed_cidrs = []
    allowed_paths: list[str] = []

    for e in entries:
        st = str(e.get("scope_type") or "").lower()
        val = str(e.get("scope_value") or "").strip()
        allowed = bool(e.get("is_allowed", True))
        if not val:
            continue
        if st == "exclusion" or not allowed:
            if val.startswith("/"):
                excluded_paths.append(val)
            else:
                excluded_hosts.add(_norm_host(val))
            continue
        if st == "domain":
            allowed_domains.append(_norm_host(val))
        elif st == "hostname":
            allowed_hosts.add(_norm_host(val))
        elif st == "ip_address":
            try:
                allowed_ips.add(str(ipaddress.ip_address(val)))
            except ValueError:
                pass
        elif st == "cidr":
            try:
                allowed_cidrs.append(ipaddress.ip_network(val, strict=False))
            except ValueError:
                pass
        elif st == "url_path":
            allowed_paths.append(val)

    if host in excluded_hosts or any(path.startswith(ep) for ep in excluded_paths):
        return "excluded"
    if allowed_paths and not any(path.startswith(ap) for ap in allowed_paths):
        return "candidate"
    if host in allowed_hosts:
        return "in_scope"
    if any(host == d or host.endswith("." + d) for d in allowed_domains if d):
        return "in_scope"
    try:
        ip_obj = ipaddress.ip_address(host)
        if str(ip_obj) in allowed_ips or any(ip_obj in net for net in allowed_cidrs):
            return "in_scope"
    except ValueError:
        pass
    return "candidate"


def _classify_and_score_endpoint(
    method: str,
    path: str,
    params: dict | None,
    source: str | None,
    status_code: int | None,
    asset_exposure: int,
    is_primary: bool,
) -> tuple[str, list[dict], int, str, list[dict], bool, bool, bool]:
    m = (method or "GET").upper()
    p = path or "/"
    src = (source or "").lower()
    param_keys = sorted(str(k) for k in (params or {}) if k)
    param_meta: list[dict] = []
    tags_seen: set[str] = set()
    for name in param_keys:
        nl = name.lower()
        rtags: list[str] = []
        if any(tok in nl for tok in ("password", "passwd", "token", "otp", "mfa", "reset", "jwt", "session", "api_key", "role", "is_admin")):
            rtags.append("auth_param")
        if any(tok in nl for tok in ("redirect", "next", "return", "goto", "continue", "dest")):
            rtags.append("redirect_candidate")
        if any(tok in nl for tok in ("url", "uri", "callback", "webhook", "fetch", "proxy", "host", "endpoint", "target")):
            rtags.append("ssrf_candidate")
        if nl in ("id", "uuid", "uid", "userid", "accountid", "orderid", "docid", "invoiceid", "profileid") or nl.endswith("_id"):
            rtags.append("idor_candidate")
        if any(tok in nl for tok in ("file", "filename", "path", "filepath", "dir", "download", "upload", "template", "include")):
            rtags.append("file_param")
        if nl in ("q", "sql", "cmd", "exec", "eval", "expr", "xml", "xsl") or any(tok in nl for tok in ("query", "search", "filter", "sort", "order")):
            rtags.append("injection_candidate")
        tags_seen.update(rtags)
        param_meta.append({"name": name, "locations": ["form" if src == "html_form" else "query"], "risk_tags": rtags})

    is_api = bool(_API_RE.search(p)) or src in ("openapi", "api_discovery", "js_api_pattern")
    is_form = src == "html_form"
    has_params = bool(param_keys)

    if _MAP_EXT_RE.search(p):
        category = "source_map"
    elif _ADMIN_RE.search(p):
        category = "admin"
    elif _AUTH_RE.search(p):
        category = "auth"
    elif _FILE_RE.search(p):
        category = "file_ops"
    elif _PII_RE.search(p):
        category = "payment_pii"
    elif is_api:
        category = "api"
    elif _STATIC_EXT_RE.search(p):
        category = "static_asset"
    elif is_form:
        category = "dynamic_form"
    elif "redirect_candidate" in tags_seen or "ssrf_candidate" in tags_seen:
        category = "redirect_ssrf"
    elif "injection_candidate" in tags_seen:
        category = "injection_sink"
    else:
        category = "general"

    score = 0
    reasons: list[dict] = []

    def add(factor: str, weight: int, reason: str) -> None:
        nonlocal score
        score += weight
        reasons.append({"factor": factor, "weight": weight, "reason": reason})

    if m in ("POST", "PUT", "PATCH", "DELETE"):
        add("http_method", 15, f"State-changing method {m}")

    if _ADMIN_RE.search(p):
        add("category_admin", 30, "Administrative, debug, or config-exposure path")
    elif _AUTH_RE.search(p):
        add("category_auth", 25, "Authentication or session lifecycle path")
    elif _FILE_RE.search(p):
        add("category_file_ops", 22, "File upload, download, or export path")
    elif _PII_RE.search(p):
        add("category_payment_pii", 20, "Account, billing, or user-data path")
    elif _MAP_EXT_RE.search(p):
        add("category_source_map", 15, "Source map file exposes client source")

    if is_api:
        add("category_api", 15, "Structured API surface")

    param_score = 0
    high_tags = sorted(tags_seen & {"auth_param", "ssrf_candidate", "file_param", "injection_candidate"})
    med_tags = sorted(tags_seen & {"idor_candidate", "redirect_candidate"})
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
        add("source_form", 8, "Discovered HTML form")
    if src in ("openapi", "api_discovery"):
        add("source_api_spec", 10, "Exposed API specification or endpoint")
    if src == "js_api_pattern":
        add("source_js_api", 8, "API route extracted from JavaScript")
    if src == "robots.txt":
        add("source_robots", 8, "Listed in robots.txt")

    if status_code in (401, 403):
        add("status_auth_boundary", 12, f"Protected boundary (HTTP {status_code})")
    elif status_code == 500:
        add("status_server_error", 10, "Server error response (HTTP 500)")
    elif status_code in (200, 201, 204, 302, 405):
        add("status_live", 5, f"Live response (HTTP {status_code})")
    elif status_code in (404, 410) and category not in ("admin", "source_map") and src != "robots.txt":
        add("status_not_found", -15, f"Not found response (HTTP {status_code})")

    if asset_exposure >= 60 or not is_primary:
        add("asset_exposure", 5, "Secondary or high-exposure host")

    if category == "static_asset" and score > 15:
        add("static_cap", 15 - score, "Static asset capped at 15")

    score = max(0, min(100, score))
    if score >= 80:
        tier = "critical"
    elif score >= 60:
        tier = "high"
    elif score >= 35:
        tier = "medium"
    else:
        tier = "low"
    return category, param_meta, score, tier, reasons, is_api, is_form, has_params


def _exposure_score(asset_type: str, host: str | None, port: int | None, scheme: str | None, scope_status: str) -> int:
    score = 0
    if asset_type == "http_service":
        score += 25
        if port is not None and port not in (80, 443):
            score += 15
        if scheme == "http":
            score += 15
    if host and _HIGH_VALUE_HOST_RE.search(host):
        score += 20
    if scope_status == "promoted":
        score += 10
    return max(0, min(100, score))


def _norm_tech(name: str) -> str:
    low = (name or "").strip().lower()
    return _TECH_ALIASES.get(low, low)


def upgrade() -> None:
    # 1. Add columns to assets
    with op.batch_alter_table("assets") as batch:
        batch.add_column(sa.Column("canonical_key", sa.String(1024), nullable=True))
        batch.add_column(sa.Column("host", sa.String(255), nullable=True))
        batch.add_column(sa.Column("port", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("scheme", sa.String(10), nullable=True))
        batch.add_column(sa.Column("scope_status", sa.String(32), nullable=False, server_default="candidate"))
        batch.add_column(sa.Column("scope_entry_id", sa.String(36), nullable=True))
        batch.add_column(sa.Column("is_primary", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(sa.Column("reachable", sa.Boolean(), nullable=True))
        batch.add_column(sa.Column("status_code", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("title", sa.String(512), nullable=True))
        batch.add_column(sa.Column("webserver", sa.String(255), nullable=True))
        batch.add_column(sa.Column("resolved_ips", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("canonical_name", sa.String(255), nullable=True))
        batch.add_column(sa.Column("discovery_sources", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("exposure_score", sa.Integer(), nullable=False, server_default="0"))
        batch.add_column(sa.Column("scan_status", sa.String(32), nullable=False, server_default="not_scanned"))
        batch.add_column(sa.Column("last_scanned_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("promoted_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("promoted_by", sa.String(255), nullable=True))
        batch.add_column(sa.Column("promotion_notes", sa.Text(), nullable=True))
        batch.create_foreign_key("fk_assets_scope_entry_id", "scope_entries", ["scope_entry_id"], ["id"], ondelete="SET NULL")

    # 2. Add columns to endpoints
    with op.batch_alter_table("endpoints") as batch:
        batch.add_column(sa.Column("canonical_url", sa.String(2048), nullable=True))
        batch.add_column(sa.Column("endpoint_category", sa.String(50), nullable=True))
        batch.add_column(sa.Column("parameter_metadata", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("discovery_sources", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("discovered_from_url", sa.String(2048), nullable=True))
        batch.add_column(sa.Column("auth_inference_source", sa.String(64), nullable=True))
        batch.add_column(sa.Column("priority_score", sa.Integer(), nullable=False, server_default="0"))
        batch.add_column(sa.Column("priority_tier", sa.String(16), nullable=False, server_default="low"))
        batch.add_column(sa.Column("priority_reasons", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("is_api", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(sa.Column("is_form", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(sa.Column("has_params", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True))

    # 3. Add columns to technologies
    with op.batch_alter_table("technologies") as batch:
        batch.add_column(sa.Column("normalized_name", sa.String(255), nullable=True))
        batch.add_column(sa.Column("category", sa.String(100), nullable=True))
        batch.add_column(sa.Column("detection_sources", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True))

    # 4. Create endpoint_technologies junction table
    op.create_table(
        "endpoint_technologies",
        sa.Column("endpoint_id", sa.String(36), sa.ForeignKey("endpoints.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("technology_id", sa.String(36), sa.ForeignKey("technologies.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("assessment_id", sa.String(36), sa.ForeignKey("assessments.id", ondelete="CASCADE"), nullable=False),
        sa.Column("detection_source", sa.String(100), nullable=True),
        sa.Column("confidence", sa.String(20), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_endpoint_technologies_endpoint_id", "endpoint_technologies", ["endpoint_id"])
    op.create_index("ix_endpoint_technologies_technology_id", "endpoint_technologies", ["technology_id"])
    op.create_index("ix_endpoint_technologies_assessment_id", "endpoint_technologies", ["assessment_id"])

    # 5. Backfill & orphan cleanup on existing data
    conn = op.get_bind()
    assessments = conn.execute(sa.text("SELECT id, target_url FROM assessments")).mappings().all()
    for a_row in assessments:
        aid = a_row["id"]
        target_url = a_row["target_url"] or ""
        primary_origin_info = _canon_http_origin(target_url)
        primary_origin = primary_origin_info[3] if primary_origin_info else None

        scope_rows = conn.execute(
            sa.text("SELECT scope_type, scope_value, is_allowed FROM scope_entries WHERE assessment_id = :aid"),
            {"aid": aid},
        ).mappings().all()
        scope_entries = [dict(r) for r in scope_rows]

        asset_rows = conn.execute(
            sa.text("SELECT id, asset_type, asset_value, parent_asset_id, discovery_source, discovered_at FROM assets WHERE assessment_id = :aid ORDER BY discovered_at ASC, id ASC"),
            {"aid": aid},
        ).mappings().all()

        valid_asset_ids = {r["id"] for r in asset_rows}
        # Clean orphaned references first
        for ep_orphan in conn.execute(
            sa.text("SELECT id, asset_id FROM endpoints WHERE assessment_id = :aid AND asset_id IS NOT NULL"),
            {"aid": aid},
        ).mappings().all():
            if ep_orphan["asset_id"] not in valid_asset_ids:
                conn.execute(sa.text("UPDATE endpoints SET asset_id = NULL WHERE id = :id"), {"id": ep_orphan["id"]})
        for tech_orphan in conn.execute(
            sa.text("SELECT id, asset_id FROM technologies WHERE assessment_id = :aid AND asset_id IS NOT NULL"),
            {"aid": aid},
        ).mappings().all():
            if tech_orphan["asset_id"] not in valid_asset_ids:
                conn.execute(sa.text("UPDATE technologies SET asset_id = NULL WHERE id = :id"), {"id": tech_orphan["id"]})

        # Deduplicate assets sharing canonical_key by re-pointing children to oldest row
        survivors: dict[str, str] = {}
        dup_remap: dict[str, str] = {}
        asset_meta: dict[str, dict] = {}
        http_service_origins: dict[str, str] = {}

        for ar in asset_rows:
            ckey, host, port, scheme = _canon_asset(ar["asset_type"], ar["asset_value"])
            if ckey in survivors:
                dup_remap[ar["id"]] = survivors[ckey]
                continue
            survivors[ckey] = ar["id"]
            is_primary = bool(primary_origin and ckey == f"http_service:{primary_origin}")
            if ar["asset_type"] == "http_service" and ckey.startswith("http_service:"):
                http_service_origins[ckey.removeprefix("http_service:")] = ar["id"]
            if ar["asset_type"] == "http_service":
                s_status = _scope_match(ar["asset_value"], scope_entries, is_host_only=False)
            elif ar["asset_type"] == "subdomain":
                s_status = _scope_match(ar["asset_value"], scope_entries, is_host_only=True)
            elif ar["asset_type"] == "network_service" and host:
                s_status = _scope_match(host, scope_entries, is_host_only=True)
            else:
                s_status = "candidate"
            if is_primary and s_status != "excluded":
                s_status = "in_scope"
            exp_score = _exposure_score(ar["asset_type"], host, port, scheme, s_status)
            sources = [ar["discovery_source"]] if ar["discovery_source"] else []
            parent_id = ar["parent_asset_id"]
            if parent_id not in valid_asset_ids or parent_id == ar["id"]:
                parent_id = None
            seen_parent: set[str] = set()
            while parent_id in dup_remap and parent_id not in seen_parent:
                seen_parent.add(parent_id)
                parent_id = dup_remap[parent_id]
            if parent_id == ar["id"]:
                parent_id = None
            conn.execute(
                sa.text(
                    "UPDATE assets SET canonical_key = :ck, host = :h, port = :p, scheme = :sc, "
                    "parent_asset_id = :pid, scope_status = :ss, is_primary = :ip, "
                    "discovery_sources = :ds, exposure_score = :es WHERE id = :id"
                ),
                {
                    "ck": ckey,
                    "h": host,
                    "p": port,
                    "sc": scheme,
                    "pid": parent_id,
                    "ss": s_status,
                    "ip": is_primary,
                    "ds": json.dumps(sources),
                    "es": exp_score,
                    "id": ar["id"],
                },
            )
            asset_meta[ar["id"]] = {"exposure": exp_score, "is_primary": is_primary}

        for old_id, keep_id in dup_remap.items():
            conn.execute(sa.text("UPDATE assets SET parent_asset_id = :keep WHERE parent_asset_id = :old"), {"keep": keep_id, "old": old_id})
            conn.execute(sa.text("UPDATE endpoints SET asset_id = :keep WHERE asset_id = :old"), {"keep": keep_id, "old": old_id})
            conn.execute(sa.text("UPDATE technologies SET asset_id = :keep WHERE asset_id = :old"), {"keep": keep_id, "old": old_id})
            conn.execute(sa.text("DELETE FROM assets WHERE id = :old"), {"old": old_id})

        # Backfill endpoints
        ep_rows = conn.execute(
            sa.text(
                "SELECT id, asset_id, url, path, http_method, parameters, discovery_source, status_code, discovered_at "
                "FROM endpoints WHERE assessment_id = :aid"
            ),
            {"aid": aid},
        ).mappings().all()
        for ep in ep_rows:
            curl, norm_path, origin = _canon_url(ep["url"] or "")
            asset_id = ep["asset_id"]
            if not asset_id and origin and origin in http_service_origins:
                asset_id = http_service_origins[origin]
            meta = asset_meta.get(asset_id or "", {"exposure": 0, "is_primary": True})
            raw_params = ep["parameters"]
            if isinstance(raw_params, str):
                try:
                    raw_params = json.loads(raw_params)
                except Exception:
                    raw_params = None
            cat, pmeta, score, tier, reasons, is_api, is_form, has_params = _classify_and_score_endpoint(
                ep["http_method"], norm_path or ep["path"], raw_params if isinstance(raw_params, dict) else None,
                ep["discovery_source"], ep["status_code"], meta["exposure"], meta["is_primary"],
            )
            sources = [ep["discovery_source"]] if ep["discovery_source"] else []
            conn.execute(
                sa.text(
                    "UPDATE endpoints SET asset_id = :aid, canonical_url = :cu, endpoint_category = :cat, "
                    "parameter_metadata = :pm, discovery_sources = :ds, priority_score = :ps, priority_tier = :pt, "
                    "priority_reasons = :pr, is_api = :ia, is_form = :ifm, has_params = :hp, last_seen_at = :ls "
                    "WHERE id = :id"
                ),
                {
                    "aid": asset_id,
                    "cu": curl,
                    "cat": cat,
                    "pm": json.dumps(pmeta),
                    "ds": json.dumps(sources),
                    "ps": score,
                    "pt": tier,
                    "pr": json.dumps(reasons),
                    "ia": is_api,
                    "ifm": is_form,
                    "hp": has_params,
                    "ls": ep["discovered_at"],
                    "id": ep["id"],
                },
            )

        # Backfill technologies (only assign asset_id when exactly 1 http_service asset exists)
        single_http_asset_id = next(iter(http_service_origins.values())) if len(http_service_origins) == 1 else None
        tech_rows = conn.execute(
            sa.text("SELECT id, asset_id, technology_name, detection_source, detected_at FROM technologies WHERE assessment_id = :aid"),
            {"aid": aid},
        ).mappings().all()
        for tech in tech_rows:
            t_asset_id = tech["asset_id"] or single_http_asset_id
            sources = [tech["detection_source"]] if tech["detection_source"] else []
            conn.execute(
                sa.text(
                    "UPDATE technologies SET asset_id = :aid, normalized_name = :nn, "
                    "detection_sources = :ds, last_seen_at = :ls WHERE id = :id"
                ),
                {
                    "aid": t_asset_id,
                    "nn": _norm_tech(tech["technology_name"]),
                    "ds": json.dumps(sources),
                    "ls": tech["detected_at"],
                    "id": tech["id"],
                },
            )

    # 6. Recreate FK constraints with ON DELETE SET NULL + add indexes
    with op.batch_alter_table("assets") as batch:
        batch.create_index("ix_assets_assessment_scope", ["assessment_id", "scope_status"])
        batch.create_index("ix_assets_assessment_canonical", ["assessment_id", "canonical_key"], unique=True)
        batch.create_index("ix_assets_parent_asset_id", ["parent_asset_id"])

    with op.batch_alter_table("endpoints") as batch:
        batch.create_index("ix_endpoints_asset_id", ["asset_id"])
        batch.create_index("ix_endpoints_assessment_priority", ["assessment_id", "priority_score"])
        batch.create_index("ix_endpoints_assessment_category", ["assessment_id", "endpoint_category"])
        batch.create_index("ix_endpoints_assessment_method_canonical", ["assessment_id", "http_method", "canonical_url"])

    with op.batch_alter_table("technologies") as batch:
        batch.create_index("ix_technologies_asset_id", ["asset_id"])
        batch.create_index("ix_technologies_assessment_asset_name", ["assessment_id", "asset_id", "normalized_name"])


def downgrade() -> None:
    with op.batch_alter_table("technologies") as batch:
        batch.drop_index("ix_technologies_assessment_asset_name")
        batch.drop_index("ix_technologies_asset_id")
        batch.drop_column("last_seen_at")
        batch.drop_column("detection_sources")
        batch.drop_column("category")
        batch.drop_column("normalized_name")

    with op.batch_alter_table("endpoints") as batch:
        batch.drop_index("ix_endpoints_assessment_method_canonical")
        batch.drop_index("ix_endpoints_assessment_category")
        batch.drop_index("ix_endpoints_assessment_priority")
        batch.drop_index("ix_endpoints_asset_id")
        batch.drop_column("last_seen_at")
        batch.drop_column("has_params")
        batch.drop_column("is_form")
        batch.drop_column("is_api")
        batch.drop_column("priority_reasons")
        batch.drop_column("priority_tier")
        batch.drop_column("priority_score")
        batch.drop_column("auth_inference_source")
        batch.drop_column("discovered_from_url")
        batch.drop_column("discovery_sources")
        batch.drop_column("parameter_metadata")
        batch.drop_column("endpoint_category")
        batch.drop_column("canonical_url")

    op.drop_index("ix_endpoint_technologies_assessment_id", table_name="endpoint_technologies")
    op.drop_index("ix_endpoint_technologies_technology_id", table_name="endpoint_technologies")
    op.drop_index("ix_endpoint_technologies_endpoint_id", table_name="endpoint_technologies")
    op.drop_table("endpoint_technologies")

    with op.batch_alter_table("assets") as batch:
        batch.drop_index("ix_assets_parent_asset_id")
        batch.drop_index("ix_assets_assessment_canonical")
        batch.drop_index("ix_assets_assessment_scope")
        batch.drop_constraint("fk_assets_scope_entry_id", type_="foreignkey")
        batch.drop_column("promotion_notes")
        batch.drop_column("promoted_by")
        batch.drop_column("promoted_at")
        batch.drop_column("last_scanned_at")
        batch.drop_column("scan_status")
        batch.drop_column("exposure_score")
        batch.drop_column("discovery_sources")
        batch.drop_column("canonical_name")
        batch.drop_column("resolved_ips")
        batch.drop_column("webserver")
        batch.drop_column("title")
        batch.drop_column("status_code")
        batch.drop_column("reachable")
        batch.drop_column("is_primary")
        batch.drop_column("scope_entry_id")
        batch.drop_column("scope_status")
        batch.drop_column("scheme")
        batch.drop_column("port")
        batch.drop_column("host")
        batch.drop_column("canonical_key")
