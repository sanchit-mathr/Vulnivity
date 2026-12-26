"""Unit tests for settings validation, metadata, retention helpers, and runtime wiring."""

from __future__ import annotations

import os
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.routes.settings import get_settings, restore_defaults, update_setting
from backend.core.evidence_manager import cleanup_old_evidence
from backend.core.logging_config import cleanup_old_logs
from backend.core.settings_service import get_effective_settings
from backend.database.models import AppSettings
from backend.integrations.base_adapter import BaseScannerAdapter, ToolAvailability


class _DummyAdapter(BaseScannerAdapter):
    tool_name = "dummy"

    def check_availability(self) -> ToolAvailability:
        return ToolAvailability(available=True, executable_path="dummy")

    def _build_arguments(self, target: str, config: dict) -> list[str]:
        return ["dummy", target]

    def parse_output(self, raw) -> list[dict]:
        return []

    def normalize_findings(self, parsed: list[dict]) -> list[dict]:
        return parsed


@pytest.mark.asyncio
async def test_get_settings_includes_control_metadata(db_session: AsyncSession):
    data = await get_settings(db=db_session)
    assert data["app_theme"]["type"] == "select"
    assert [o["value"] for o in data["app_theme"]["options"]] == ["dark", "light"]
    assert data["default_scan_profile"]["type"] == "select"
    assert [o["value"] for o in data["default_scan_profile"]["options"]] == [
        "passive", "standard", "comprehensive"
    ]
    assert data["request_rate_limit"]["type"] == "number"
    assert data["request_rate_limit"]["unit"] == "req/s"
    assert data["max_concurrent_jobs"]["type"] == "number"
    assert data["max_scan_duration"]["type"] == "number"
    assert data["max_scan_duration"]["min"] == 0
    assert data["cve_auto_update"]["type"] == "boolean"
    assert data["report_classification"]["type"] == "select"


@pytest.mark.asyncio
async def test_app_theme_validation_and_normalization(db_session: AsyncSession):
    res = await update_setting("app_theme", "LIGHT", db=db_session)
    assert res == {"key": "app_theme", "value": "light"}

    effective = await get_effective_settings(db_session)
    assert effective["app_theme"] == "light"

    with pytest.raises(HTTPException) as exc_info:
        await update_setting("app_theme", "neon", db=db_session)
    assert exc_info.value.status_code == 422


@pytest.mark.asyncio
async def test_cve_auto_update_validation_and_effective_setting(db_session: AsyncSession):
    res = await update_setting("cve_auto_update", "TRUE", db=db_session)
    assert res == {"key": "cve_auto_update", "value": "true"}

    effective = await get_effective_settings(db_session)
    assert effective["cve_auto_update"] is True

    res2 = await update_setting("cve_auto_update", "false", db=db_session)
    assert res2 == {"key": "cve_auto_update", "value": "false"}
    effective2 = await get_effective_settings(db_session)
    assert effective2["cve_auto_update"] is False

    with pytest.raises(HTTPException) as exc_info:
        await update_setting("cve_auto_update", "maybe", db=db_session)
    assert exc_info.value.status_code == 422


@pytest.mark.asyncio
async def test_retention_settings_exposed_in_effective_settings(db_session: AsyncSession):
    await update_setting("log_retention_days", "14", db=db_session)
    await update_setting("evidence_retention_days", "90", db=db_session)

    effective = await get_effective_settings(db_session)
    assert effective["log_retention_days"] == 14
    assert effective["evidence_retention_days"] == 90


@pytest.mark.asyncio
async def test_restore_defaults_deletes_configurable_rows_and_preserves_sensitive(db_session: AsyncSession):
    await update_setting("app_theme", "light", db=db_session)
    await update_setting("request_rate_limit", "42", db=db_session)
    db_session.add(AppSettings(key="secret_key", value="keep-me"))
    await db_session.flush()

    await restore_defaults(db=db_session)

    settings_after = await get_settings(db=db_session)
    assert settings_after["app_theme"]["value"] == "dark"
    assert settings_after["app_theme"]["is_default"] is True
    assert settings_after["request_rate_limit"]["value"] == "10"
    assert settings_after["request_rate_limit"]["is_default"] is True

    secret = (
        await db_session.execute(select(AppSettings).where(AppSettings.key == "secret_key"))
    ).scalar_one_or_none()
    assert secret is not None and secret.value == "keep-me"


@pytest.mark.asyncio
async def test_base_adapter_uses_config_rate_limit_over_env_default():
    adapter = _DummyAdapter()
    fake_limiter = MagicMock()
    fake_limiter.acquire = AsyncMock()
    fake_registry = MagicMock()
    fake_registry.get = AsyncMock(return_value=fake_limiter)

    fake_proc = MagicMock()
    fake_proc.returncode = 0
    fake_proc.communicate = AsyncMock(return_value=(b"", b""))

    with (
        patch("backend.core.rate_limiter.get_scan_limiter_registry", return_value=fake_registry),
        patch("backend.integrations.base_adapter.asyncio.create_subprocess_exec", AsyncMock(return_value=fake_proc)),
    ):
        await adapter.execute(
            "https://example.com",
            config={"assessment_id": "assess-123", "rate_limit": 27},
        )

    fake_registry.get.assert_awaited_once_with("assess-123", 27.0)
    fake_limiter.acquire.assert_awaited_once()


def test_cleanup_old_logs_keeps_active_log_and_removes_expired_rotated_logs(tmp_path: Path):
    active = tmp_path / "vulnivity.log"
    expired = tmp_path / "vulnivity.log.1"
    recent = tmp_path / "vulnivity.log.2"
    active.write_text("active", encoding="utf-8")
    expired.write_text("old", encoding="utf-8")
    recent.write_text("new", encoding="utf-8")

    old_ts = time.time() - (40 * 86400)
    os.utime(active, (old_ts, old_ts))
    os.utime(expired, (old_ts, old_ts))

    removed = cleanup_old_logs(tmp_path, retention_days=30)
    assert removed == 1
    assert active.exists()
    assert recent.exists()
    assert not expired.exists()


def test_cleanup_old_evidence_removes_only_expired_files_and_empty_dirs(tmp_path: Path):
    old_dir = tmp_path / "VAPT-OLD" / "finding-1"
    new_dir = tmp_path / "VAPT-NEW" / "finding-2"
    old_dir.mkdir(parents=True)
    new_dir.mkdir(parents=True)

    old_file = old_dir / "shot.png"
    new_file = new_dir / "shot.png"
    old_file.write_bytes(b"old")
    new_file.write_bytes(b"new")

    old_ts = time.time() - (400 * 86400)
    os.utime(old_file, (old_ts, old_ts))

    removed = cleanup_old_evidence(tmp_path, retention_days=365)
    assert removed == ["VAPT-OLD/finding-1/shot.png"]
    assert not old_file.exists()
    assert not old_dir.exists()
    assert new_file.exists()
