"""Socket authorization must precede any assessment lookup."""
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend.core.auth import _create_token
from backend.main import app


@pytest.mark.parametrize("token", ["", "invalid", _create_token("unknown")])
def test_bad_socket_session(token, monkeypatch):
    read = AsyncMock()
    monkeypatch.setattr("backend.api.routes.progress._build_progress", read)
    with TestClient(app).websocket_connect("/api/v1/assessments/local/ws") as ws:
        ws.send_text(token)
        with pytest.raises(WebSocketDisconnect) as error:
            ws.receive_json()
        assert error.value.code == 4401
    read.assert_not_awaited()


def test_socket_authenticated(monkeypatch):
    read = AsyncMock(return_value={"status": "pending"})
    monkeypatch.setattr("backend.api.routes.progress._build_progress", read)
    with TestClient(app).websocket_connect("/api/v1/assessments/local/ws") as ws:
        ws.send_text(_create_token("admin"))
        assert ws.receive_json() == {"status": "pending"}
    read.assert_awaited_once()


def test_socket_reopen_reads_current_assessment(monkeypatch):
    async def snapshot(aid, db):
        return {"assessment_id": aid, "status": "pending"}

    monkeypatch.setattr("backend.api.routes.progress._build_progress", snapshot)
    client = TestClient(app)
    for aid in ("one", "two", "one"):
        with client.websocket_connect(f"/api/v1/assessments/{aid}/ws") as ws:
            ws.send_text(_create_token("admin"))
            assert ws.receive_json()["assessment_id"] == aid


def test_socket_missing_assessment_closes_without_data(monkeypatch):
    read = AsyncMock(return_value={"error": "Assessment not found"})
    monkeypatch.setattr("backend.api.routes.progress._build_progress", read)
    with TestClient(app).websocket_connect("/api/v1/assessments/missing/ws") as ws:
        ws.send_text(_create_token("admin"))
        with pytest.raises(WebSocketDisconnect) as error:
            ws.receive_json()
        assert error.value.code == 4404


def test_placeholder_keys_are_not_shared():
    from backend.config import Settings
    one = Settings(_env_file=None, secret_key="")  # noqa: S106
    two = Settings(_env_file=None, secret_key="change-this-to-a-long-random-secret-key")  # noqa: S106
    assert len(one.secret_key) >= 48 and len(two.secret_key) >= 48
    assert one.secret_key != two.secret_key
