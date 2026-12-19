"""Offline inventory and report boundary tests. No real or invented scanner findings."""
import logging
from pathlib import Path

import pytest
from sqlalchemy import func, select

from backend.config import settings
from backend.core.finding_normalizer import _sanitize_text
from backend.core.logging_config import _SafeFormatter
from backend.database.models import Finding, ScanJob
from backend.integrations.zap_adapter import ZapAdapter


@pytest.mark.parametrize("launcher", ["zap.bat", "ZAP.exe"])
def test_inventory_spaces_no_process(tmp_path, launcher, monkeypatch):
    directory = tmp_path / "Program Files" / "Zed Attack Proxy"
    directory.mkdir(parents=True)
    file = directory / launcher
    file.write_bytes(b"metadata test only")
    (directory / "zap-1.2.3.jar").touch()
    monkeypatch.setattr(settings, "ZAP_PATH", str(file))
    monkeypatch.setattr(settings, "zap_executable", "")
    adapter = ZapAdapter()
    monkeypatch.setattr(adapter, "_resolve_executable", lambda: pytest.fail("Unexpected lookup"))
    status = adapter.installation_status()
    assert status["installation"] == "installed" and status["readable"]
    assert status["version"] == "1.2.3"
    assert status["runtime"] == status["connectivity"] == "not_checked"
    assert status["assessment"] == "unverified"
    (directory / "zap-2.3.4.jar").touch()
    assert adapter.installation_status()["version"] is None


def test_missing_invalid_unreadable(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "ZAP_PATH", "")
    monkeypatch.setattr(settings, "zap_executable", "")
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    monkeypatch.setattr(ZapAdapter, "_resolve_executable", lambda self: None)
    assert ZapAdapter().installation_status()["installation"] == "not_installed"
    for path in ("zap.exe", str(tmp_path / "missing" / "zap.bat"), str(tmp_path / "other.exe")):
        assert ZapAdapter(path).installation_status()["installation"] == "configuration_invalid"
    def deny(*args):
        raise PermissionError
    monkeypatch.setattr(Path, "open", deny)
    result = ZapAdapter(str(tmp_path / "ZAP.exe")).installation_status()
    assert not result["readable"] and "unreadable" in result["error"]


@pytest.mark.asyncio
async def test_inventory_api_no_connectivity_claim(client, monkeypatch, tmp_path):
    from backend.core import tool_manager
    file = tmp_path / "ZAP.exe"
    file.write_bytes(b"metadata test only")
    monkeypatch.setattr(settings, "zap_executable", str(file))
    monkeypatch.setattr(settings, "ZAP_API_KEY", "PRIVATE_MARKER")
    monkeypatch.setattr(tool_manager, "_TOOL_REGISTRY",
                        [t for t in tool_manager._TOOL_REGISTRY if t["key"] == "zap"])
    monkeypatch.setattr(ZapAdapter, "check_availability", lambda self: pytest.fail("Unexpected probe"))
    response = await client.get("/api/v1/tools/status")
    assert response.status_code == 200
    assert "PRIVATE_MARKER" not in response.text
    row = response.json()["tools"][0]
    assert row["readiness"]["installation"] == "installed"
    assert row["available"] is False
    assert row["readiness"]["connectivity"] == "not_checked"


def test_log_and_evidence_privacy(monkeypatch):
    monkeypatch.setattr(settings, "ZAP_API_KEY", "PRIVATE_MARKER")
    text = "PRIVATE_MARKER api.key=HIDDEN_VALUE ?apikey=HIDDEN_VALUE&public=yes"
    record = logging.LogRecord("test", logging.INFO, "test", 1, "%s", (text,), None)
    for output in [_SafeFormatter().format(record), _sanitize_text(text)]:
        assert "PRIVATE_MARKER" not in output and "HIDDEN_VALUE" not in output


@pytest.mark.asyncio
async def test_import_boundaries(client, db_session, public_dns):
    response = await client.post("/api/v1/assessments", json={
        "name": "Offline review", "organization": "Test", "target_url": "https://example.invalid/"})
    assert response.status_code == 201
    aid = response.json()["id"]
    url = f"/api/v1/findings/import/zap?assessment_id={aid}"
    def count(model):
        return select(func.count()).select_from(model).where(model.assessment_id == aid)

    for data in [{}, {"site": {}}, {"site": [{"alerts": [None]}]}, {"site": [None]}]:
        assert (await client.post(url, json=data)).status_code == 422
    assert (await client.post(url, content=b"bad")).status_code == 415
    headers = {"Content-Type": "application/json"}
    assert (await client.post(url, content=b"x" * 2097153, headers=headers)).status_code == 413
    response = await client.post(url, json={"site": [{"alerts": []}]})
    assert response.json() == {"source": "manual_import", "imported": 0, "duplicates": 0}
    assert await db_session.scalar(count(Finding)) == 0
    assert await db_session.scalar(count(ScanJob)) == 0


def test_shared_port_blocks_credentials_and_launch(monkeypatch):
    from backend.integrations import zap_adapter

    monkeypatch.setattr(settings, "app_port", 8080)
    monkeypatch.setattr(settings, "ZAP_PORT", 8080)
    monkeypatch.setattr(settings, "ZAP_API_KEY", "PRIVATE_MARKER")
    def forbidden(*args, **kwargs):
        pytest.fail("No network or subprocess allowed on a conflicting port")

    monkeypatch.setattr(zap_adapter.requests, "get", forbidden)
    monkeypatch.setattr(zap_adapter.subprocess, "Popen", forbidden)
    adapter = ZapAdapter()
    inventory = adapter.installation_status()
    assert inventory["endpoint"] == "configuration_invalid"
    assert "PRIVATE_MARKER" not in str(inventory)
    assert adapter.check_availability().available is False
    assert adapter.connect() is False
    with pytest.raises(RuntimeError, match="same configured port"):
        adapter.start_daemon()
    with pytest.raises(RuntimeError, match="same configured port"):
        _ = adapter._base_url


def test_inventory_disagreement_is_diagnosed_without_network(tmp_path, monkeypatch):
    from backend.integrations import zap_adapter

    monkeypatch.setattr(settings, "app_port", 8000)
    monkeypatch.setattr(settings, "ZAP_PORT", 8080)
    monkeypatch.setattr(settings, "zap_executable", "")
    monkeypatch.setattr(settings, "ZAP_PATH", "")
    adapter = ZapAdapter()
    monkeypatch.setattr(adapter, "_resolve_executable", lambda: None)
    monkeypatch.setattr(adapter, "installation_status", lambda: {"installation": "installed", "endpoint_error": None})
    monkeypatch.setattr(zap_adapter.requests, "get", lambda *a, **k: pytest.fail("Network forbidden"))
    status = adapter.check_availability()
    assert not status.available and status.error_code == "ZAP-DISCOVERY-002"
    assert "installed" in status.error
    assert adapter._cached_availability is None
    monkeypatch.setattr(adapter, "installation_status", lambda: {"installation": "not_installed", "endpoint_error": None})
    assert adapter.check_availability().error_code == "ZAP-DISCOVERY-001"


def test_embedded_migrations_preserve_application_logs(tmp_path):
    """Use a separate interpreter because logging and lifespan are process-wide."""
    import os
    import subprocess
    import sys

    env = dict(os.environ, DATABASE_URL="sqlite+aiosqlite:///" + (tmp_path / "startup.db").as_posix(),
               DATA_DIR=str(tmp_path), LOGS_DIR=str(tmp_path), REPORTS_DIR=str(tmp_path),
               EVIDENCE_DIR=str(tmp_path), TEMP_DIR=str(tmp_path), LOG_LEVEL="INFO")
    code = """
import asyncio
from backend.main import app, lifespan
from backend.core.event_manager import EventManager
from backend.database.database import AsyncSessionLocal
from backend.database.models import Assessment, Environment, ScanProfile
async def run():
    async with lifespan(app):
        async with AsyncSessionLocal() as db:
            obj = Assessment(id="local-log-check", assessment_code="LOCAL", name="Logging",
                             organization="Test", target_url="https://example.invalid",
                             environment=Environment.STAGING, scan_profile=ScanProfile.PASSIVE)
            db.add(obj)
            await db.flush()
            await EventManager(db, obj.id).log("local_check", "PRIVATE_TEST_DATA", result_count=0)
            await db.rollback()
asyncio.run(run())
"""
    subprocess.run([sys.executable, "-B", "-c", code], env=env, check=True, timeout=30)
    log = (tmp_path / "vulnivity.log").read_text(encoding="utf-8")
    assert "Database initialized" in log and "Vulnivity shutting down" in log
    assert "assessment=local-log-check" in log and "event=local_check" in log
    assert "count=0" in log and "PRIVATE_TEST_DATA" not in log
