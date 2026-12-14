"""
Event manager — persists structured activity log entries during assessment execution.
"""

import logging
import re
from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import object_session

from backend.core.finding_normalizer import _sanitize_text
from backend.database.models import ActivityLog, EventSeverity, ScanJob

logger = logging.getLogger("Vulnivity.core.event_manager")


def public_message(message: str) -> str:
    """Keep diagnostics and request details out of persisted activity."""
    if "Traceback (most recent call last)" in message:
        return "Unexpected failure. Review protected server diagnostics."
    text = _sanitize_text(message)
    text = re.sub(r"(?i)(https?://)(?:[^/\s@]+@)?([^/?#\s]+)[^\s]*", r"\1\2", text)
    text = re.sub(r"(?i)\b(?:authorization|cookie|set-cookie|x-api-key|api[_-]?key|password|secret|token)\s*[:=].*", "[REDACTED]", text)
    return text.splitlines()[0][:500] if text.strip() else "No details recorded"


def job_error_code(job: ScanJob) -> str | None:
    """Missing historical detail is not evidence for any particular cause."""
    code = (job.configuration_snapshot or {}).get("error_code")
    if isinstance(code, str) and re.fullmatch(r"[A-Z][A-Z0-9-]{2,49}", code):
        return code
    return "JOB-UNCLASSIFIED" if job.error_message else None


def mapping_summary(snapshot: dict | None) -> str | None:
    """Keep aggregate counts separate from claims about individual sources."""
    snapshot = snapshot or {}
    found = snapshot.get("endpoints_discovered")
    saved = snapshot.get("endpoints_persisted")
    if not all(type(n) is int and n >= 0 for n in (found, saved)):
        return None
    result = f"Endpoint mapping returned {found} endpoints and saved {saved}."
    if not snapshot.get("scanner_records"):
        result += " Individual source outcomes were not recorded."
    if found == 0:
        result += " Coverage is unverified."
    return result


def known_count(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


def public_operations(job: ScanJob) -> list[dict]:
    """Expose saved outcomes only, never adapter payloads or execution settings."""
    records = (job.configuration_snapshot or {}).get("scanner_records")
    if not isinstance(records, list):
        return []
    rows = []
    for record in records:
        if not isinstance(record, dict):
            continue
        code = record.get("error_code")
        rows.append({
            **{key: known_count(record.get(key)) for key in (
                "result_count", "parsed_count", "accepted_count", "saved_count",
            )},
            "tool": public_message(str(record.get("scanner") or "unknown")),
            "status": public_message(str(record.get("state") or "unknown")),
            "error_code": code if isinstance(code, str) and re.fullmatch(r"[A-Z0-9-]{3,50}", code) else None,
            "reason": public_message(str(record["reason"])) if record.get("reason") else None,
            "exit_code": record.get("exit_code") if type(record.get("exit_code")) is int else None,
        })
    return rows


def audit_operation(job: ScanJob, record: dict, timestamp: datetime) -> None:
    """Persist an existing operation outcome in the same transaction as its job."""
    session = object_session(job) if isinstance(job, ScanJob) else None
    if session is None:
        return
    status = record["state"]
    severity = (EventSeverity.ERROR if status in {"failed", "timed_out", "launch_failed"} else
                EventSeverity.WARNING if record["error_code"] else EventSeverity.INFO)
    details = {key: record.get(key) for key in (
        "duration_seconds", "exit_code", "result_count", "error_code", "started_at",
        "parsed_count", "accepted_count", "saved_count", "completed_at",
    )}
    details.update(tool=record["scanner"], status=status)
    message = record.get("reason") or (
        "Adapter returned data. Process completion is unverified."
        if status == "returned" and record.get("exit_code") is None else "Operation outcome recorded."
    )
    session.add(ActivityLog(
        assessment_id=job.assessment_id, job_id=job.id, event_type="tool_outcome",
        severity=severity, timestamp=timestamp, details=details, message=public_message(message),
    ))


class EventManager:
    """Writes activity log entries to the database for a given assessment."""

    def __init__(self, db: AsyncSession, assessment_id: str, job_id: str | None = None) -> None:
        self._db = db
        self._assessment_id = assessment_id
        self._job_id = job_id
        self.gaps: list[str] = []

    async def log(
        self,
        event_type: str,
        message: str,
        severity: EventSeverity = EventSeverity.INFO,
        *,
        result_count: int | None = None,
        finding_id: str | None = None,
    ) -> None:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,99}", event_type):
            raise ValueError("Invalid event type")
        severity = EventSeverity(severity)
        message = public_message(message)
        details = {}
        if finding_id:
            details["finding_id"] = finding_id
        module = None
        if result_count is not None:
            if type(result_count) is not int or result_count < 0:
                raise ValueError("Expected a nonnegative count")
            details["result_count"] = result_count
        if self._job_id:
            job = await self._db.get(ScanJob, self._job_id)
            if not job or job.assessment_id != self._assessment_id:
                raise ValueError("Job does not belong to this assessment")
            module = job.module_name
            code = job_error_code(job)
            if code:
                details["error_code"] = code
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
        log_fn(
            "assessment=%s job=%s module=%s event=%s status=%s code=%s duration_s=%s exit=%s count=%s",
            self._assessment_id, self._job_id, module, event_type,
            getattr(details.get("status"), "value", None), details.get("error_code"),
            details.get("duration_seconds"), details.get("exit_code"), result_count,
        )
