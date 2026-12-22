from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings as env_settings

logger = logging.getLogger("Vulnivity.core.settings_service")

# Keys considered sensitive — never logged, never returned in bulk reads
_SENSITIVE_KEYS = frozenset({
    "secret_key",
    "nvd_api_key",
    "zap_api_key",
    "admin_password",
    "auth_token_version",
    "auth_revoked_jtis",
})

# Mapping from AppSettings key → Settings attribute and type coercion
_SETTING_MAP: dict[str, tuple[str, type]] = {
    "default_scan_profile": ("default_scan_profile", str),
    "request_rate_limit": ("request_rate_limit", int),
    "max_concurrent_jobs": ("max_concurrent_jobs", int),
    "max_scan_duration": ("max_scan_duration_seconds", int),
    "log_retention_days": ("log_retention_days", int),
    "evidence_retention_days": ("evidence_retention_days", int),
}


async def get_effective_settings(db: AsyncSession) -> dict[str, Any]:
    """
    Return the effective runtime configuration, merging env settings with DB overrides.
    Sensitive keys are excluded from the result.
    """
    from backend.database.models import AppSettings  # local import avoids circular

    result = await db.execute(select(AppSettings))
    db_rows = {row.key: row.value for row in result.scalars().all()
               if row.key.casefold() not in _SENSITIVE_KEYS}

    effective: dict[str, Any] = {
        "default_scan_profile": env_settings.default_scan_profile,
        "request_rate_limit": env_settings.request_rate_limit,
        "max_concurrent_jobs": env_settings.max_concurrent_jobs,
        "max_scan_duration_seconds": env_settings.max_scan_duration_seconds,
        "max_crawl_depth": env_settings.max_crawl_depth,
        "max_discovered_urls": env_settings.max_discovered_urls,
        # Retention & intelligence defaults
        "log_retention_days": 30,
        "evidence_retention_days": 365,
        "cve_auto_update": bool(env_settings.cisa_kev_auto_update),
        # Non-sensitive UI settings
        "app_theme": "dark",
        "report_organization": "",
        "report_classification": "CONFIDENTIAL",
    }

    # DB values override env defaults for the keys that are user-configurable
    for db_key, (env_attr, coerce) in _SETTING_MAP.items():
        if db_key in db_rows:
            try:
                value = coerce(db_rows[db_key])
                if coerce is int:
                    if db_key == "max_scan_duration":
                        if value < 0:
                            raise ValueError("Negative limit")
                    elif value <= 0:
                        raise ValueError("Nonpositive limit")
                if db_key == "default_scan_profile" and value not in {"passive", "standard", "comprehensive"}:
                    raise ValueError("Unknown profile")
                effective[env_attr] = value
            except (ValueError, TypeError) as exc:
                logger.warning(
                    "Invalid DB setting '%s'='%s': %s — using env default",
                    db_key, db_rows[db_key], exc,
                )

    # Boolean DB setting
    if "cve_auto_update" in db_rows:
        raw_bool = str(db_rows["cve_auto_update"]).strip().lower()
        if raw_bool in {"true", "false"}:
            effective["cve_auto_update"] = raw_bool == "true"
        else:
            logger.warning(
                "Invalid DB setting 'cve_auto_update'='%s' — using default",
                db_rows["cve_auto_update"],
            )

    # Pass through remaining DB-only keys
    for k, v in db_rows.items():
        if k == "app_theme":
            theme = str(v).strip().lower()
            if theme in {"dark", "light"}:
                effective[k] = theme
            else:
                logger.warning("Invalid DB setting 'app_theme'='%s' — using 'dark'", v)
        elif k in {"report_organization", "report_classification"}:
            effective[k] = v

    return effective


async def build_assessment_config_snapshot(
    db: AsyncSession,
    scan_profile: str,
) -> dict[str, Any]:
    """
    Build an immutable config snapshot for a new assessment run.
    This is stored in Assessment.configuration_snapshot so mid-run setting
    changes do not affect an ongoing scan.
    """
    effective = await get_effective_settings(db)
    return {
        "scan_profile": scan_profile,
        "rate_limit_rps": effective.get("request_rate_limit", env_settings.request_rate_limit),
        "max_concurrent_jobs": effective.get("max_concurrent_jobs", env_settings.max_concurrent_jobs),
        "max_scan_duration_seconds": effective.get(
            "max_scan_duration_seconds", env_settings.max_scan_duration_seconds
        ),
        "max_crawl_depth": effective.get("max_crawl_depth", env_settings.max_crawl_depth),
        "max_discovered_urls": effective.get("max_discovered_urls", env_settings.max_discovered_urls),
        "report_organization": effective.get("report_organization", ""),
        "report_classification": effective.get("report_classification", "CONFIDENTIAL"),
    }
