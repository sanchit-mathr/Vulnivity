"""
Event manager — persists structured activity log entries during assessment execution.
"""

import logging
import re
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.finding_normalizer import _sanitize_text
from backend.database.models import ActivityLog, EventSeverity, ScanJob

logger = logging.getLogger("Vulnivity.core.event_manager")


def public_message(message: str) -> str:
    """Keep diagnostics and request details out of persisted activity."""
    if "Traceback (most recent call last)" in message:
        return "Unexpected failure. Review protected server diagnostics."
    text = _sanitize_text(message)
    text = re.sub(r"(?i)(https?://)(?:[^/\s@]+@)?([^/?#\s]+)[^\s]*", r"\1\2", text)
    text = re.sub(r"(?i)\b(?:authorization|cookie|set-cookie|x-api-key|token)\s*[:=].*", "[REDACTED]", text)
    return text.splitlines()[0][:500] if text.strip() else "No details recorded"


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
        *,
        result_count: int | None = None,
    ) -> None:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,99}", event_type):
            raise ValueError("Invalid event type")
        severity = EventSeverity(severity)
        message = public_message(message)
        details = {}
        if result_count is not None:
            if type(result_count) is not int or result_count < 0:
                raise ValueError("Expected a nonnegative count")
            details["result_count"] = result_count
        if self._job_id:
            job = await self._db.get(ScanJob, self._job_id)
            if not job or job.assessment_id != self._assessment_id:
                raise ValueError("Job does not belong to this assessment")
            details.update(status=job.status, duration_seconds=job.duration_seconds,
                           exit_code=job.exit_code)

        entry = ActivityLog(
            assessment_id=self._assessment_id,
            job_id=self._job_id,
            details=details or None,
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
