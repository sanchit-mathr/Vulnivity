"""Application settings API routes."""

import logging

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.database import get_db
from backend.database.models import AppSettings

logger = logging.getLogger("Vulnivity.api.settings")
router = APIRouter(prefix="/settings", tags=["Settings"])

# Settings that must never be returned to the frontend
_SENSITIVE_KEYS = {"secret_key", "nvd_api_key", "zap_api_key"}

# Default settings with descriptions
_DEFAULTS: dict[str, tuple[str, str]] = {
    "app_theme": ("dark", "UI theme: dark or light"),
    "default_scan_profile": ("passive", "Default scan profile for new assessments"),
    "request_rate_limit": ("10", "Maximum HTTP requests per second during scans"),
    "max_concurrent_jobs": ("2", "Maximum simultaneous scan jobs"),
    "max_scan_duration": ("0", "Maximum scan duration in seconds (0 = unlimited)"),
    "report_organization": ("", "Organization name for report cover pages"),
    "report_classification": ("CONFIDENTIAL", "Default report classification label"),
    "log_retention_days": ("30", "Number of days to retain log files"),
    "evidence_retention_days": ("365", "Number of days to retain evidence files"),
    "cve_auto_update": ("false", "Automatically update CVE intelligence on startup"),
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
    if key == "default_scan_profile" and value not in {"passive", "standard", "comprehensive"}:
        raise HTTPException(422, "Invalid profile")
    if key == "max_scan_duration":
        if not value.isdecimal() or len(value) > 9 or int(value) < 0:
            raise HTTPException(422, "Expected a non-negative integer (0 for unlimited)")
    elif key in {"request_rate_limit", "max_concurrent_jobs",
                 "log_retention_days", "evidence_retention_days"}:
        if not value.isdecimal() or len(value) > 9 or int(value) < 1:
            raise HTTPException(422, "Expected a positive integer")
    if key.startswith("report_") and (len(value) > 255 or (key == "report_classification" and not value.strip())):
        raise HTTPException(422, "Invalid report setting")

    result = await db.execute(select(AppSettings).where(AppSettings.key == key))
    setting = result.scalar_one_or_none()

    if setting is None:
        _, description = _DEFAULTS.get(key, ("", ""))
        setting = AppSettings(key=key, value=value, description=description)
        db.add(setting)
    else:
        setting.value = value

    await db.flush()
    logger.info("Setting updated: %s", key)
    return {"key": key, "value": value}


@router.post("/restore-defaults")
async def restore_defaults(db: AsyncSession = Depends(get_db)) -> dict:
    """Reset all settings to their default values."""
    result = await db.execute(select(AppSettings))
    rows = result.scalars().all()
    for row in rows:
        if row.key not in _SENSITIVE_KEYS and row.key in _DEFAULTS:
            row.value = _DEFAULTS[row.key][0]
    await db.flush()
    logger.info("Settings restored to defaults")
    return {"message": "Settings restored to defaults"}
