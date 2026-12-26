"""Application settings API routes."""

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import settings as env_settings
from backend.core.logging_config import cleanup_old_logs
from backend.database.database import get_db
from backend.database.models import AppSettings

logger = logging.getLogger("Vulnivity.api.settings")
router = APIRouter(prefix="/settings", tags=["Settings"])

# Settings that must never be returned to the frontend
_SENSITIVE_KEYS = {
    "secret_key",
    "nvd_api_key",
    "zap_api_key",
    "admin_password",
    "auth_token_version",
    "auth_revoked_jtis",
}

# Default settings with descriptions
_DEFAULTS: dict[str, tuple[str, str]] = {
    "app_theme": ("dark", "UI theme: dark or light"),
    "default_scan_profile": ("passive", "Default scan profile for new assessments"),
    "request_rate_limit": ("10", "Maximum HTTP requests per second during scans (passive profile caps at 5 req/s)"),
    "max_concurrent_jobs": ("2", "Maximum simultaneous scan jobs"),
    "max_scan_duration": ("0", "Maximum duration per scan phase in seconds (0 = unlimited)"),
    "report_organization": ("", "Organization name for report cover pages"),
    "report_classification": ("CONFIDENTIAL", "Default report classification label"),
    "log_retention_days": ("30", "Number of days to retain rotated log files"),
    "evidence_retention_days": ("365", "Number of days to retain evidence files"),
    "cve_auto_update": ("false", "Automatically update CISA KEV catalog on startup"),
}

# UI control metadata returned alongside each setting (additive — preserves value/description/is_default)
_SETTING_META: dict[str, dict[str, Any]] = {
    "app_theme": {
        "type": "select",
        "category": "Appearance",
        "label": "App Theme",
        "options": [
            {"value": "dark", "label": "Dark"},
            {"value": "light", "label": "Light"},
        ],
    },
    "default_scan_profile": {
        "type": "select",
        "category": "Scanning",
        "label": "Default Scan Profile",
        "options": [
            {"value": "passive", "label": "Passive (low-impact, 5 req/s max)"},
            {"value": "standard", "label": "Standard (controlled active checks)"},
            {"value": "comprehensive", "label": "Comprehensive (expanded authorized scan)"},
        ],
    },
    "request_rate_limit": {
        "type": "number",
        "category": "Scanning",
        "label": "Request Rate Limit",
        "min": 1,
        "max": 500,
        "unit": "req/s",
    },
    "max_concurrent_jobs": {
        "type": "number",
        "category": "Scanning",
        "label": "Max Concurrent Jobs",
        "min": 1,
        "max": 100,
        "unit": "jobs",
    },
    "max_scan_duration": {
        "type": "number",
        "category": "Scanning",
        "label": "Max Scan Duration",
        "min": 0,
        "max": 86400,
        "unit": "seconds",
    },
    "report_organization": {
        "type": "text",
        "category": "Reporting",
        "label": "Report Organization",
        "placeholder": "e.g. Acme Security",
    },
    "report_classification": {
        "type": "select",
        "category": "Reporting",
        "label": "Report Classification",
        "options": [
            {"value": "CONFIDENTIAL", "label": "CONFIDENTIAL"},
            {"value": "RESTRICTED", "label": "RESTRICTED"},
            {"value": "INTERNAL", "label": "INTERNAL"},
            {"value": "PUBLIC", "label": "PUBLIC"},
        ],
    },
    "log_retention_days": {
        "type": "number",
        "category": "Retention & Intelligence",
        "label": "Log Retention Days",
        "min": 1,
        "max": 3650,
        "unit": "days",
    },
    "evidence_retention_days": {
        "type": "number",
        "category": "Retention & Intelligence",
        "label": "Evidence Retention Days",
        "min": 1,
        "max": 3650,
        "unit": "days",
    },
    "cve_auto_update": {
        "type": "boolean",
        "category": "Retention & Intelligence",
        "label": "CVE Auto Update",
        "options": [
            {"value": "true", "label": "Enabled"},
            {"value": "false", "label": "Disabled"},
        ],
    },
}


@router.get("")
async def get_settings(db: AsyncSession = Depends(get_db)) -> dict:
    """Return all non-sensitive application settings."""
    result = await db.execute(select(AppSettings))
    rows = result.scalars().all()
    stored = {row.key: row.value for row in rows if row.key.casefold() not in _SENSITIVE_KEYS}

    # Merge with defaults for any keys not yet stored
    merged = {}
    for key, (default_value, description) in _DEFAULTS.items():
        merged[key] = {
            "value": stored.get(key, default_value),
            "description": description,
            "is_default": key not in stored,
            **_SETTING_META.get(key, {}),
        }
    return merged


@router.put("/{key}")
async def update_setting(
    key: str,
    value: str,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Update a single application setting."""
    if key not in _DEFAULTS or key in _SENSITIVE_KEYS:
        raise HTTPException(400, "Unknown or protected setting")
    if key == "app_theme":
        value = value.strip().lower()
        if value not in {"dark", "light"}:
            raise HTTPException(422, "Invalid theme. Expected 'dark' or 'light'")
    elif key == "cve_auto_update":
        value = value.strip().lower()
        if value not in {"true", "false"}:
            raise HTTPException(422, "Expected 'true' or 'false'")
    elif key == "default_scan_profile":
        value = value.strip().lower()
        if value not in {"passive", "standard", "comprehensive"}:
            raise HTTPException(422, "Invalid profile")
    elif key == "max_scan_duration":
        if not value.isdecimal() or len(value) > 9 or int(value) < 0:
            raise HTTPException(422, "Expected a non-negative integer (0 for unlimited)")
    elif key in {"request_rate_limit", "max_concurrent_jobs",
                 "log_retention_days", "evidence_retention_days"}:
        if not value.isdecimal() or len(value) > 9 or int(value) < 1:
            raise HTTPException(422, "Expected a positive integer")
    elif key.startswith("report_"):
        if len(value) > 255 or (key == "report_classification" and not value.strip()):
            raise HTTPException(422, "Invalid report setting")
        value = value.strip()

    result = await db.execute(select(AppSettings).where(AppSettings.key == key))
    setting = result.scalar_one_or_none()

    if setting is None:
        _, description = _DEFAULTS.get(key, ("", ""))
        setting = AppSettings(key=key, value=value, description=description)
        db.add(setting)
    else:
        setting.value = value

    await db.flush()
    if key == "log_retention_days":
        try:
            cleanup_old_logs(env_settings.logs_dir, int(value))
        except Exception as exc:
            logger.warning("Log retention cleanup failed: %s", type(exc).__name__)
    logger.info("Setting updated: %s", key)
    return {"key": key, "value": value}


@router.post("/restore-defaults")
async def restore_defaults(db: AsyncSession = Depends(get_db)) -> dict:
    """Reset all configurable settings to their default values."""
    result = await db.execute(select(AppSettings))
    rows = result.scalars().all()
    for row in rows:
        if row.key not in _SENSITIVE_KEYS and row.key in _DEFAULTS:
            await db.delete(row)
    await db.flush()
    logger.info("Settings restored to defaults")
    return {"message": "Settings restored to defaults"}
