"""Tool availability status endpoint."""

import asyncio
import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from backend.core.event_manager import public_message
from backend.core.tool_manager import ToolManager, get_zap_adapter
from backend.database.database import get_db

logger = logging.getLogger("Vulnivity.api.tools")
router = APIRouter(tags=["Tools"])

_tool_manager = ToolManager()

_NUCLEI_TEMPLATE_CATEGORIES = ["cves", "exposures", "misconfiguration", "vulnerabilities", "default-logins", "network"]


class NucleiTemplatePrefs(BaseModel):
    enabled_categories: list[str]


@router.get("/tools/status")
async def get_tool_status(refresh: bool = False) -> dict:
    """Return availability status for all configured security tools."""
    return {"tools": await _tool_manager.check_all_tools(refresh=refresh)}


@router.post("/tools/zap/check")
async def check_zap_runtime_and_connectivity() -> dict[str, Any]:
    """Explicitly check OWASP ZAP Java runtime and REST API connectivity."""
    adapter = get_zap_adapter()
    status = await asyncio.to_thread(adapter.runtime_and_connectivity_status)
    return {"tool": status}


@router.post("/tools/zap/start")
async def start_zap_daemon() -> dict[str, Any]:
    """Explicitly launch OWASP ZAP daemon on localhost and return verified status."""
    adapter = get_zap_adapter()
    conflict = adapter.endpoint_conflict()
    if conflict:
        raise HTTPException(400, detail=conflict)
    try:
        await asyncio.to_thread(adapter.ensure_running)
    except (RuntimeError, OSError) as exc:
        raise HTTPException(503, detail=public_message(str(exc))) from exc
    status = await asyncio.to_thread(adapter.runtime_and_connectivity_status)
    return {"tool": status}


@router.post("/tools/zap/stop")
async def stop_zap_daemon() -> dict[str, Any]:
    """Stop a Vulnivity-managed OWASP ZAP daemon process if running."""
    adapter = get_zap_adapter()
    await asyncio.to_thread(adapter.stop_daemon)
    status = await asyncio.to_thread(adapter.runtime_and_connectivity_status)
    return {"tool": status}


@router.get("/tools/nuclei/templates")
async def get_nuclei_template_categories() -> dict[str, Any]:
    """
    4c: Return the available Nuclei template categories and the current saved selection.
    """

    # We import db lazily to avoid circular issues
    return {
        "available_categories": _NUCLEI_TEMPLATE_CATEGORIES,
        "description": {
            "cves": "Known CVE exploits and PoCs",
            "exposures": "Sensitive file and data exposures",
            "misconfiguration": "Service and application misconfigurations",
            "vulnerabilities": "Generic vulnerability checks",
            "default-logins": "Default credential checks",
            "network": "Network-layer checks",
        },
    }


@router.get("/tools/nuclei/templates/selection")
async def get_nuclei_selection(db=Depends(get_db)) -> dict[str, Any]:
    """Return the saved Nuclei template category selection."""
    import json

    from sqlalchemy import select

    from backend.database.models import AppSettings

    result = await db.execute(
        select(AppSettings).where(AppSettings.key == "nuclei_template_categories")
    )
    row = result.scalar_one_or_none()
    if row and row.value:
        try:
            enabled = json.loads(row.value)
        except (TypeError, ValueError):
            raise HTTPException(500, "Saved tool preferences could not be read.") from None
    else:
        enabled = _NUCLEI_TEMPLATE_CATEGORIES

    return {"enabled_categories": enabled}


@router.put("/tools/nuclei/templates/selection")
async def save_nuclei_selection(
    payload: NucleiTemplatePrefs,
    db=Depends(get_db),
) -> dict[str, Any]:
    """
    4c: Save the user's Nuclei template category selection.
    """
    import json

    from sqlalchemy import select

    from backend.database.models import AppSettings

    # Validate categories
    invalid = [c for c in payload.enabled_categories if c not in _NUCLEI_TEMPLATE_CATEGORIES]
    if invalid:
        raise HTTPException(status_code=422, detail=f"Unknown template categories: {invalid}")

    value = json.dumps(payload.enabled_categories)
    result = await db.execute(
        select(AppSettings).where(AppSettings.key == "nuclei_template_categories")
    )
    row = result.scalar_one_or_none()
    if row:
        row.value = value
    else:
        db.add(AppSettings(
            key="nuclei_template_categories",
            value=value,
            description="Enabled Nuclei template categories",
        ))
    await db.flush()
    logger.info("Nuclei template categories saved: %s", payload.enabled_categories)
    return {"enabled_categories": payload.enabled_categories}


@router.get("/tools/nuclei/last-scan-matches")
async def get_last_nuclei_matches(
    assessment_id: str | None = None,
    db=Depends(get_db),
) -> dict[str, Any]:
    """
    4c: Return template IDs matched during the last Nuclei scan for an assessment.
    """
    from sqlalchemy import select

    from backend.database.models import Finding

    query = select(Finding.scanner_raw).where(
        Finding.discovered_by == "nuclei",
        Finding.scanner_raw.isnot(None),
    )
    if assessment_id:
        query = query.where(Finding.assessment_id == assessment_id)

    result = await db.execute(query)
    rows = result.scalars().all()

    matched_templates = []
    for raw in rows:
        if isinstance(raw, dict):
            tmpl_id = raw.get("template_id", raw.get("rule_id", ""))
            if tmpl_id and tmpl_id not in matched_templates:
                matched_templates.append(tmpl_id)

    return {"matched_templates": matched_templates, "count": len(matched_templates)}
