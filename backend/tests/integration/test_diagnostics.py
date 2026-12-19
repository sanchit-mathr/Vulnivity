"""Shared API diagnostics. Uses the isolated client, no external services."""
import logging
import re

import pytest
from sqlalchemy.exc import SQLAlchemyError

from backend.core import tool_manager
from backend.core.auth import require_auth
from backend.core.logging_config import request_id
from backend.main import app

pytestmark = pytest.mark.asyncio


def verify(response, code):
    assert response.json()["error_code"] == code
    assert response.headers["X-Error-Code"] == code
    ref = response.headers["X-Request-ID"]
    assert re.fullmatch("[0-9a-f]{32}", ref)
    assert response.json()["request_id"] == ref
    assert request_id.get() == "-"
    return ref


async def test_validation_and_lookup(client, caplog):
    caplog.set_level(logging.INFO, logger="Vulnivity.main")
    a = await client.get("/api/v1/assessments/absent?token=PRIVATE_MARKER")
    b = await client.post("/api/v1/findings", json={"irrelevant": "PRIVATE_MARKER"})
    assert verify(a, "ASSESSMENTS-404") != verify(b, "FINDINGS-422")
    assert "PRIVATE_MARKER" not in caplog.text + b.text
    assert "route=/api/v1/assessments/{assessment_id}" in caplog.text
    assert "status=422" in caplog.text
    assert all("input" not in issue for issue in b.json()["detail"])


async def test_auth_and_unmatched(client, monkeypatch):
    monkeypatch.delitem(app.dependency_overrides, require_auth)
    verify(await client.get("/api/v1/settings"), "SETTINGS-401")
    verify(await client.get("/api/v1/missing"), "API-404")


@pytest.mark.parametrize("kind,code", [(SQLAlchemyError, "DB-ERROR"), (OSError, "APP-IO"),
                                      (TimeoutError, "APP-TIMEOUT"), (RuntimeError, "APP-UNEXPECTED")])
async def test_unexpected_failure(client, monkeypatch, kind, code, caplog):
    async def fail():
        raise kind("PRIVATE_MARKER")
    monkeypatch.setitem(app.dependency_overrides, require_auth, fail)
    response = await client.get("/api/v1/settings")
    assert response.status_code == 500
    verify(response, code)
    assert code in caplog.text and "PRIVATE_MARKER" not in caplog.text + response.text


async def test_degraded_health(client, db_session, monkeypatch):
    async def fail(*args):
        raise SQLAlchemyError("PRIVATE_MARKER")
    monkeypatch.setattr(db_session, "execute", fail)
    response = await client.get("/api/v1/health")
    assert response.json()["error_code"] == "DB-HEALTH"
    assert response.json()["status"] == "degraded"
    assert response.headers["X-Request-ID"]


async def test_independent_inventory_errors(client, monkeypatch):
    async def check(self, definition):
        if definition["key"] == "first":
            raise RuntimeError("PRIVATE_MARKER")
        return tool_manager.ToolStatus("Second", "", available=True)
    monkeypatch.setattr(tool_manager, "_TOOL_REGISTRY", [
        {"key": "first", "name": "First"}, {"key": "second", "name": "Second"}])
    monkeypatch.setattr(tool_manager.ToolManager, "check_tool", check)
    response = await client.get("/api/v1/tools/status")
    first, second = response.json()["tools"]
    assert first["error_code"] == "TOOL-CHECK" and not first["available"]
    assert second["available"] and not second["error_code"]
    assert "PRIVATE_MARKER" not in response.text


async def test_rate_limit_preserves_reference_and_avoids_request_data():
    from httpx import ASGITransport, AsyncClient

    from backend.core.rate_limiter import RateLimitMiddleware
    from backend.main import create_app

    isolated = create_app()
    for layer in isolated.user_middleware:
        if layer.cls is RateLimitMiddleware:
            layer.kwargs["requests_per_window"] = 0
    async with AsyncClient(transport=ASGITransport(app=isolated), base_url="http://test") as client:
        response = await client.get("/api/v1/health?token=PRIVATE_MARKER")
    assert response.status_code == 429
    verify(response, "API-429")
    assert "PRIVATE_MARKER" not in response.text


async def test_formatter_hides_credentials_even_from_library_logs():
    from backend.core.logging_config import _SafeFormatter
    for message in ["GET http://user:PRIVATE_MARKER@localhost/path?q=PRIVATE_MARKER",
                    "GET /settings?value=PRIVATE_MARKER HTTP/1.1", "Authorization: Bearer PRIVATE_MARKER",
                    "cookie: sid=PRIVATE_MARKER", "password=PRIVATE_MARKER", "access_token=PRIVATE_MARKER"]:
        record = logging.LogRecord("third_party", logging.WARNING, "", 0, "%s", (message,), None)
        assert "PRIVATE_MARKER" not in _SafeFormatter().format(record)
