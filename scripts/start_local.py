"""Supervise one local API and its Vite child. Never launch assessment tools."""
import argparse
import asyncio
import ipaddress
import logging
from contextlib import nullcontext
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import webbrowser

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
FRONT = ROOT / "frontend"


class StartupError(Exception):
    pass


def check_endpoint(host, port, label):
    if host not in {"::1", "127.0.0.1"} or not 1 <= port <= 65535:
        raise StartupError(f"STARTUP-CONFIG - Invalid {label} loopback address or port.")
    family = socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
    with socket.socket(family) as probe:
        if family == socket.AF_INET6:
            probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        try:
            probe.bind((host, port))
        except OSError as exc:
            raise StartupError(f"STARTUP-PORT - Cannot bind {label} on {host} port {port} "
                               f"(OS error {exc.errno}). Check existing listeners.") from None


def preflight(cfg):
    ports = (cfg.app_port, cfg.frontend_port, cfg.ZAP_PORT)
    if len(set(ports)) != len(ports):
        raise StartupError("STARTUP-CONFLICT - APP_PORT, FRONTEND_PORT and ZAP_PORT must differ.")
    check_endpoint(cfg.app_host, cfg.app_port, "API")
    check_endpoint("127.0.0.1", cfg.frontend_port, "frontend")
    node = shutil.which("node")
    if not node:
        raise StartupError("STARTUP-NODE - Install Node.js and reopen the terminal.")
    if not all((FRONT / "node_modules" / relative).is_file() for relative in (
        "vite/bin/vite.js", "@vitejs/plugin-react/package.json",
        "react/package.json", "react-dom/package.json", "react-router-dom/package.json",
    )):
        raise StartupError("STARTUP-VITE - Run npm ci in frontend first.")
    return node


async def ready(client, url, process, *, frontend=False):
    import httpx
    for _ in range(60):
        exit_code = process.poll() if process is not None else None
        if exit_code is not None:
            raise StartupError(f"STARTUP-VITE - Frontend exited with code {exit_code}.")
        try:
            response = await client.get(url)
            if response.status_code == 200:
                if frontend and '<title>Vulnivity</title>' in response.text:
                    return
                if not frontend:
                    data = response.json()
                    if data.get("status") == "ok" and data.get("database") == "ok":
                        return
                    raise StartupError("STARTUP-DB - Database health check failed.")
        except (OSError, ValueError, httpx.HTTPError):
            pass
        await asyncio.sleep(.25)
    raise StartupError(f"STARTUP-HEALTH - No healthy response from {url}")


async def serve(cfg, node, args):
    import httpx
    import uvicorn
    from backend.main import app

    host = cfg.app_host
    api = f"http://{'[::1]' if host == '::1' else host}:{cfg.app_port}"
    ui = f"http://127.0.0.1:{cfg.frontend_port}"
    server = uvicorn.Server(uvicorn.Config(app, host=host, port=cfg.app_port,
                                          access_log=False, log_level=cfg.log_level.lower()))
    task = asyncio.create_task(server.serve())
    process = None
    try:
        async with asyncio.timeout(60):
            while not server.started:
                if task.done() or server.should_exit:
                    raise StartupError("STARTUP-API - Backend stopped during initialization.")
                await asyncio.sleep(.1)
            async with httpx.AsyncClient(timeout=1, trust_env=False) as client:
                await ready(client, api + "/api/v1/health", None)
                print(f"API and database healthy at {api}")
                env = dict(os.environ, APP_HOST=host, APP_PORT=str(cfg.app_port),
                           FRONTEND_PORT=str(cfg.frontend_port))
                process = subprocess.Popen([node, "node_modules/vite/bin/vite.js"],
                                           cwd=FRONT, env=env)
                await ready(client, ui, process, frontend=True)
                await ready(client, ui + "/api/v1/health", process)
                entry = await client.get(ui + "/src/main.tsx", timeout=10)
                if entry.status_code != 200 or "javascript" not in entry.headers.get("content-type", ""):
                    raise StartupError("STARTUP-UI - Frontend entry module did not compile.")
        print(f"STARTUP-READY - Frontend and API proxy healthy at {ui}")
        if args.check:
            return
        if not args.no_browser:
            if not await asyncio.to_thread(webbrowser.open, ui):
                print(f"STARTUP-BROWSER - Open {ui} manually.")
        print("Keep this terminal open. Press Ctrl+C to stop Vulnivity.")
        while not task.done() and not server.should_exit:
            if process.poll() is not None:
                raise StartupError(f"FRONTEND-EXIT - Vite exited with code {process.returncode}.")
            await asyncio.sleep(.5)
    except TimeoutError:
        raise StartupError("STARTUP-TIMEOUT - Local startup exceeded 60 seconds.") from None
    finally:
        server.should_exit = True
        if process is not None and process.poll() is None:
            process.terminate()
            await asyncio.to_thread(process.wait, timeout=8)
        await task


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    storage = tempfile.TemporaryDirectory(prefix="vulnivity-check-") if args.check else nullcontext()
    with storage as temp:
        if args.check:
            root = Path(temp)
            os.environ.update(DATA_DIR=temp, DATABASE_URL="sqlite+aiosqlite:///" + (root / "check.db").as_posix(),
                              LOGS_DIR=str(root / "logs"), REPORTS_DIR=str(root / "reports"),
                              EVIDENCE_DIR=str(root / "evidence"), TEMP_DIR=str(root / "temp"))
            print("Isolated startup check. Temporary database and logs.")
        from backend.config import settings
        try:
            asyncio.run(serve(settings, preflight(settings), args))
        finally:
            logging.shutdown()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except StartupError as exc:
        sys.exit(str(exc))
    except PermissionError as exc:
        sys.exit(f"STARTUP-PERMISSION - Access denied (OS error {exc.errno}). Check file and process permissions.")
    except ImportError as exc:
        sys.exit(f"STARTUP-DEPENDENCY - Missing Python dependency {exc.name}. See docs/INSTALLATION.md.")
    except Exception as exc:
        sys.exit(f"STARTUP-ERROR - {type(exc).__name__}. Check configuration and startup logs.")
