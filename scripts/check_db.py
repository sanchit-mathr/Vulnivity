#!/usr/bin/env python3
"""Quick DB inspection script for debugging."""
import asyncio, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
from backend.database.database import AsyncSessionLocal
from sqlalchemy import text

async def main():
    async with AsyncSessionLocal() as db:
        rows = await db.execute(text(
            "SELECT id, status, name FROM assessments ORDER BY created_at DESC LIMIT 5"
        ))
        print("== Assessments ==")
        for r in rows:
            print(" ", r)

        rows2 = await db.execute(text(
            "SELECT module_name, status, error_message FROM scan_jobs ORDER BY created_at DESC LIMIT 15"
        ))
        print("== Scan Jobs ==")
        for r in rows2:
            print(" ", r)

        rows3 = await db.execute(text(
            "SELECT event_type, message FROM activity_logs ORDER BY timestamp DESC LIMIT 10"
        ))
        print("== Activity Logs (latest 10) ==")
        for r in rows3:
            print(" ", r)

asyncio.run(main())
