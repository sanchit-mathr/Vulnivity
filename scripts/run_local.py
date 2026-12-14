#!/usr/bin/env python3
"""
Start Vulnivity backend server locally.
Defaults to IPv6 loopback (::1) — not accessible from other machines.

Usage:
    python scripts/run_local.py [--port 8000] [--reload]
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import uvicorn
from backend.config import settings


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Vulnivity backend")
    parser.add_argument("--host", default=settings.app_host, help="Host to bind to")
    parser.add_argument("--port", type=int, default=settings.app_port, help="Port to bind to")
    parser.add_argument("--reload", action="store_true", help="Enable auto-reload for development")
    args = parser.parse_args()
    if args.port == settings.ZAP_PORT or args.port == settings.frontend_port:
        parser.error("STARTUP-CONFLICT - This port is reserved for ZAP or the frontend.")
    if args.port != settings.app_port or args.host != settings.app_host:
        print("STARTUP-PROXY - CLI overrides differ from the frontend proxy. Use start.ps1 or update .env.")
    display_host = f"[{args.host}]" if ":" in args.host else args.host

    print(f"\n  Vulnivity backend starting on http://{display_host}:{args.port}")
    print(f"  API docs available at http://{display_host}:{args.port}/api/docs")
    print(f"  Press Ctrl+C to stop.\n")

    uvicorn.run(
        "backend.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
