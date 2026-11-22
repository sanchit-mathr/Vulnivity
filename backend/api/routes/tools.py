"""Tool availability status endpoint."""

import logging

from fastapi import APIRouter

from backend.core.tool_manager import ToolManager

logger = logging.getLogger("Vulnivity.api.tools")
router = APIRouter(tags=["Tools"])

_tool_manager = ToolManager()


@router.get("/tools/status")
async def get_tool_status() -> dict:
    """Return availability status for all configured security tools."""
    return {"tools": await _tool_manager.check_all_tools()}
