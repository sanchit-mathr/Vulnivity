"""Offline launcher checks. No subprocesses or target requests."""
import socket
from types import SimpleNamespace

import pytest

from scripts.start_local import StartupError, check_endpoint, preflight, ready


@pytest.mark.parametrize("host,port", [("0.0.0.0", 8000), ("127.0.0.1", 65536), ("::1", 0)])  # noqa: S104
def test_invalid_binding(host, port):
    with pytest.raises(StartupError, match="STARTUP-CONFIG"):
        check_endpoint(host, port, "test")


def test_occupied_port_preserves_listener():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        with pytest.raises(StartupError, match="STARTUP-PORT"):
            check_endpoint(*listener.getsockname(), "frontend")
        assert listener.fileno() != -1


def test_conflicting_services():
    cfg = SimpleNamespace(app_port=8080, frontend_port=5173, ZAP_PORT=8080)
    with pytest.raises(StartupError, match="STARTUP-CONFLICT"):
        preflight(cfg)


@pytest.mark.asyncio
async def test_database_degraded_rejects_http_200():
    class Client:
        async def get(self, url):
            return SimpleNamespace(status_code=200, json=lambda: {"status": "degraded", "database": "error"})

    with pytest.raises(StartupError, match="STARTUP-DB"):
        await ready(Client(), "/health", None)


@pytest.mark.asyncio
async def test_frontend_exit_aborts_check():
    with pytest.raises(StartupError, match="STARTUP-VITE"):
        await ready(None, "/", SimpleNamespace(poll=lambda: 1), frontend=True)
