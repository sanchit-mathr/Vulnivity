#!/usr/bin/env python3
"""
Initialize the Vulnivity database.
Creates all tables and applies default settings.
"""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.config import settings
from backend.database.database import AsyncSessionLocal, init_db
from backend.database.models import AppSettings


async def main() -> None:
    print(f"Initializing database at: {settings.database_url}")
    settings.ensure_directories()
    await init_db()

    # Seed default settings
    async with AsyncSessionLocal() as session:
        defaults = {
            "app_theme": "dark",
            "default_scan_profile": "passive",
            "request_rate_limit": "10",
            "max_concurrent_jobs": "2",
            "max_scan_duration": "3600",
            "report_organization": "",
            "report_classification": "CONFIDENTIAL",
            "log_retention_days": "30",
            "evidence_retention_days": "365",
            "cve_auto_update": "false",
        }
        from sqlalchemy import select

        for key, value in defaults.items():
            result = await session.execute(select(AppSettings).where(AppSettings.key == key))
            existing = result.scalar_one_or_none()
            if existing is None:
                session.add(AppSettings(key=key, value=value))
        await session.commit()
        print(f"Default settings seeded ({len(defaults)} entries).")

    print("Database initialization complete.")


if __name__ == "__main__":
    asyncio.run(main())
