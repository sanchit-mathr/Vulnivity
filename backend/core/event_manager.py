"""
Event manager — persists structured activity log entries during assessment execution.
"""

import logging
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import ActivityLog, EventSeverity

logger = logging.getLogger("Vulnivity.core.event_manager")


class EventManager:
    """Writes activity log entries to the database for a given assessment."""

    def __init__(self, db: AsyncSession, assessment_id: str, job_id: str | None = None) -> None:
        self._db = db
        self._assessment_id = assessment_id
        self._job_id = job_id

    async def log(
        self,
        event_type: str,
        message: str,
        severity: EventSeverity = EventSeverity.INFO,
    ) -> None:
        entry = ActivityLog(
            assessment_id=self._assessment_id,
            job_id=self._job_id,
            event_type=event_type,
            message=message,
            severity=severity,
            timestamp=datetime.now(timezone.utc),
        )
        self._db.add(entry)
        # Flush so callers can observe progress without waiting for a commit
        await self._db.flush()

        log_fn = {
            EventSeverity.DEBUG: logger.debug,
            EventSeverity.INFO: logger.info,
            EventSeverity.WARNING: logger.warning,
            EventSeverity.ERROR: logger.error,
            EventSeverity.CRITICAL: logger.critical,
        }.get(severity, logger.info)
        log_fn("[%s] %s: %s", self._assessment_id, event_type, message)
