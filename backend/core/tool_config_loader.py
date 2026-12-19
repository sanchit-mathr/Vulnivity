"""
Tool configuration loader.

Loads authoritative tool settings from `config/tool_config.yaml` and optional
local overrides from `tool_config.yaml` if present. Caches parsed YAML with safe defaults.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

logger = logging.getLogger("Vulnivity.core.tool_config_loader")

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent
_CONFIG_YAML = _REPO_ROOT / "config" / "tool_config.yaml"
_ROOT_YAML = _REPO_ROOT / "tool_config.yaml"

_DEFAULT_TOOL_CONFIG: dict[str, dict[str, Any]] = {
    "nmap": {
        "default_ports": (
            "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,"
            "1723,3306,3389,5900,8080,8443,8888"
        ),
        "timing": "T3",
        "timeout_seconds": 0,
    },
    "subfinder": {
        "timeout_seconds": 0,
        "rate_limit": 10,
    },
    "httpx": {
        "timeout_seconds": 0,
        "follow_redirects": True,
    },
    "katana": {
        "depth": 3,
        "concurrency": 10,
        "rate_limit": 10,
        "timeout_seconds": 0,
        "max_urls": 300,
    },
    "nuclei": {
        "timeout_seconds": 0,
        "approved_tags": ["cve", "exposure", "misconfiguration", "takeover", "vulnerabilities"],
        "excluded_tags": ["dos", "fuzz", "brute-force", "intrusive"],
    },
    "zap": {
        "port": 8090,
        "timeout_seconds": 0,
        "spider_timeout_seconds": 0,
        "passive_scan_timeout_seconds": 0,
        "active_scan_timeout_seconds": 0,
    },
    "testssl": {
        "timeout_seconds": 0,
    },
}

_cached_tool_config: dict[str, dict[str, Any]] | None = None


def _read_yaml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        logger.warning("Could not load tool config from %s: %s", path, exc)
        return {}


def load_tool_configs(force_reload: bool = False) -> dict[str, dict[str, Any]]:
    """Load and merge tool configurations from config/tool_config.yaml."""
    global _cached_tool_config
    if _cached_tool_config is not None and not force_reload:
        return _cached_tool_config

    merged: dict[str, dict[str, Any]] = {k: dict(v) for k, v in _DEFAULT_TOOL_CONFIG.items()}

    config_data = _read_yaml(_CONFIG_YAML)
    tools_section = config_data.get("tools")
    if isinstance(tools_section, dict):
        for tool_key, values in tools_section.items():
            if isinstance(values, dict):
                merged.setdefault(tool_key, {}).update(values)

    # Support optional local override file if present without failing when removed
    if _ROOT_YAML.is_file():
        root_data = _read_yaml(_ROOT_YAML)
        for tool_key in _DEFAULT_TOOL_CONFIG:
            override = root_data.get(tool_key)
            if isinstance(override, dict):
                merged.setdefault(tool_key, {}).update(override)

    _cached_tool_config = merged
    return merged


def get_tool_config(tool_name: str) -> dict[str, Any]:
    """Return effective YAML config dict for a specific tool key."""
    configs = load_tool_configs()
    return dict(configs.get(tool_name.lower(), {}))
