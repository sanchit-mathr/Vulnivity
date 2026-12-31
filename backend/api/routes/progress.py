"""
Assessment progress, worker liveness, and structured activity endpoints.

GET  /assessments/{id}/progress  — JSON snapshot with live counts & liveness
GET  /assessments/{id}/activity  — Paginated/searchable structured activity feed
WS   /assessments/{id}/ws        — WebSocket stream (pushed every 2 s while running)
"""

import asyncio
import json
import logging
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect
from sqlalchemy import func, or_, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from backend.core.auth import SESSION_COOKIE_NAME, require_auth_token
from backend.core.event_manager import (
    job_error_code,
    mapping_summary,
    public_message,
    public_operations,
)
from backend.core.job_manager import get_job_manager
from backend.database.database import AsyncSessionLocal, get_db
from backend.database.models import (
    ActivityLog,
    Assessment,
    AssessmentStatus,
    Asset,
    CoverageEntry,
    CoverageStatus,
    Endpoint,
    EventSeverity,
    Finding,
    JobStatus,
    ScanJob,
    Technology,
    ValidationStatus,
)

logger = logging.getLogger("Vulnivity.api.progress")
router = APIRouter(tags=["Progress"])
stream_router = APIRouter()

_PHASE_LABELS = [
    "Scope Validation",
    "Reconnaissance",
    "Technology Detection",
    "Endpoint Mapping",
    "Configuration Assessment",
    "Vulnerability Assessment",
    "Result Normalization",
    "Validation Review",
    "Assessment Completion",
]

_DEBUG_EVENT_TYPES = frozenset({
    "cancel_requested",
    "phase_start_1",
    "phase_start_2",
    "phase_start_3",
    "phase_start_4",
    "phase_start_5",
    "phase_start_6",
    "phase_start_7",
    "phase_start_8",
    "phase_complete_1",
    "phase_complete_2",
    "phase_complete_3",
    "phase_complete_4",
    "phase_complete_5",
    "phase_complete_6",
    "phase_complete_7",
    "phase_complete_8",
})


async def _collect_live_counts(
    db: AsyncSession,
    assessment_id: str,
    jobs: list[ScanJob],
) -> dict[str, Any]:
    """Query live persisted counts so analysts can inspect results before completion."""
    scope_rows = (
        await db.execute(
            select(Asset.scope_status, func.count(Asset.id))
            .where(Asset.assessment_id == assessment_id)
            .group_by(Asset.scope_status)
        )
    ).all()
    scope_counts = {str(r[0]): int(r[1]) for r in scope_rows}
    assets_total = sum(scope_counts.values())

    tech_total = int(
        (await db.execute(select(func.count(Technology.id)).where(Technology.assessment_id == assessment_id))).scalar_one()
    )
    ep_total = int(
        (await db.execute(select(func.count(Endpoint.id)).where(Endpoint.assessment_id == assessment_id))).scalar_one()
    )
    ep_high_crit = int(
        (
            await db.execute(
                select(func.count(Endpoint.id)).where(
                    Endpoint.assessment_id == assessment_id,
                    Endpoint.priority_tier.in_(["critical", "high"]),
                )
            )
        ).scalar_one()
    )

    finding_sev_rows = (
        await db.execute(
            select(Finding.severity, func.count(Finding.id))
            .where(Finding.assessment_id == assessment_id)
            .group_by(Finding.severity)
        )
    ).all()
    findings_by_severity = {getattr(r[0], "value", str(r[0])): int(r[1]) for r in finding_sev_rows}
    findings_total = sum(findings_by_severity.values())

    finding_val_rows = (
        await db.execute(
            select(Finding.validation_status, func.count(Finding.id))
            .where(Finding.assessment_id == assessment_id)
            .group_by(Finding.validation_status)
        )
    ).all()
    by_validation = {getattr(r[0], "value", str(r[0])): int(r[1]) for r in finding_val_rows}

    cov_rows = (
        await db.execute(
            select(CoverageEntry.coverage_status, func.count(CoverageEntry.id))
            .where(CoverageEntry.assessment_id == assessment_id)
            .group_by(CoverageEntry.coverage_status)
        )
    ).all()
    by_cov = {getattr(r[0], "value", str(r[0])): int(r[1]) for r in cov_rows}

    tech_job = next((j for j in reversed(jobs) if j.module_name == "technology_detection"), None)
    tech_snap = (tech_job.configuration_snapshot or {}) if tech_job else {}
    map_job = next((j for j in reversed(jobs) if j.module_name == "endpoint_mapping"), None)
    map_snap = (map_job.configuration_snapshot or {}) if map_job else {}

    # Latest persisted record timestamp across assets/tech/endpoints/findings
    timestamps: list[datetime] = []
    ts_pairs: tuple[tuple[Any, Any], ...] = (
        (Asset, Asset.discovered_at),
        (Technology, Technology.detected_at),
        (Endpoint, Endpoint.discovered_at),
        (Finding, Finding.created_at),
    )
    for model, col in ts_pairs:
        ts = (await db.execute(select(func.max(col)).where(model.assessment_id == assessment_id))).scalar_one()
        if ts is not None:
            timestamps.append(ts if ts.tzinfo else ts.replace(tzinfo=UTC))
    latest_result_at = max(timestamps).isoformat() if timestamps else None

    return {
        "assets_total": assets_total,
        "assets_in_scope": scope_counts.get("in_scope", 0),
        "assets_promoted": scope_counts.get("promoted", 0),
        "assets_candidate": scope_counts.get("candidate", 0),
        "technologies_total": tech_total,
        "raw_tech_detections": tech_snap.get("detections_total"),
        "tech_reconciliation": tech_snap.get("tech_reconciliation"),
        "endpoints_total": ep_total,
        "endpoints_critical_high": ep_high_crit,
        "endpoint_source_breakdown": map_snap.get("source_breakdown"),
        "findings_total": findings_total,
        "findings_potential": by_validation.get(ValidationStatus.POTENTIAL.value, 0),
        "findings_confirmed": by_validation.get(ValidationStatus.CONFIRMED.value, 0),
        "findings_false_positive": by_validation.get(ValidationStatus.FALSE_POSITIVE.value, 0),
        "findings_by_severity": findings_by_severity,
        "coverage_total": sum(by_cov.values()),
        "coverage_findings_detected": by_cov.get(CoverageStatus.FINDING_DETECTED.value, 0),
        "coverage_not_assessed": by_cov.get(CoverageStatus.NOT_ASSESSED.value, 0),
        "last_result_at": latest_result_at,
    }


def _safe_job_reconciliation(job: ScanJob) -> dict[str, Any] | None:
    snap = job.configuration_snapshot or {}
    out: dict[str, Any] = {}
    for key in (
        "tech_reconciliation",
        "source_breakdown",
        "asset_coverage",
        "subdomains_found",
        "in_scope_subdomains",
        "candidates_not_probed",
        "dns_resolved",
        "live_http_services",
        "nmap_services_found",
        "planned_assets_count",
        "skipped_cap_assets_count",
        "assets_checked",
        "issues_found",
        "findings_persisted",
        "orphaned_endpoints",
        "orphaned_technologies",
        "priority_counts",
    ):
        if key in snap and snap[key] is not None:
            out[key] = snap[key]
    return out or None


async def _build_progress(assessment_id: str, db: AsyncSession) -> dict:
    assessment = await db.get(Assessment, assessment_id)
    if assessment is None:
        return {"error": "Assessment not found"}

    jobs_result = await db.execute(
        select(ScanJob)
        .where(ScanJob.assessment_id == assessment_id)
        .order_by(ScanJob.created_at, ScanJob.id)
    )
    jobs = list(jobs_result.scalars().all())

    logs_result = await db.execute(
        select(ActivityLog)
        .where(ActivityLog.assessment_id == assessment_id)
        .order_by(ActivityLog.timestamp.desc(), ActivityLog.id.desc())
        .limit(20)
    )
    recent_logs = list(reversed(logs_result.scalars().all()))

    completed = sum(1 for j in jobs if j.status == JobStatus.COMPLETED)
    failed = sum(1 for j in jobs if j.status == JobStatus.FAILED)
    skipped = sum(1 for j in jobs if j.status == JobStatus.SKIPPED)
    pending = sum(1 for j in jobs if j.status == JobStatus.PENDING)
    running = sum(1 for j in jobs if j.status == JobStatus.RUNNING)

    current_phase = next(
        (j.module_name.replace("_", " ").title() for j in jobs if j.status == JobStatus.RUNNING and j.module_name != "orchestrator"),
        None,
    )

    elapsed_seconds = None
    if assessment.started_at:
        end = assessment.completed_at or datetime.now(UTC)
        start = assessment.started_at
        if start.tzinfo is None:
            start = start.replace(tzinfo=UTC)
        if end.tzinfo is None:
            end = end.replace(tzinfo=UTC)
        elapsed_seconds = round((end - start).total_seconds(), 1)

    orchestrator_job_id = next(
        (j.id for j in jobs if j.module_name == "orchestrator"), None
    )
    jm = get_job_manager()
    is_live = jm.is_running(orchestrator_job_id) if orchestrator_job_id else False
    runtime = jm.get_runtime_state(orchestrator_job_id)
    live_counts = await _collect_live_counts(db, assessment_id, jobs)
    last_activity_at = recent_logs[-1].timestamp.isoformat() if recent_logs else None
    last_result_at = runtime.get("last_result_at") or live_counts.pop("last_result_at", None)
    completed_units = runtime.get("completed_units")
    total_units = runtime.get("total_units")
    progress_mode = (
        "bounded"
        if isinstance(completed_units, int) and isinstance(total_units, int) and total_units > 0
        else "indeterminate"
    )

    return {
        "assessment_id": assessment_id,
        "assessment_code": assessment.assessment_code,
        "updated_at": assessment.updated_at.isoformat(),
        "name": assessment.name,
        "target_url": public_message(assessment.target_url),
        "status": assessment.status,
        "scan_profile": assessment.scan_profile,
        "current_phase": current_phase,
        "phase_labels": _PHASE_LABELS,
        "started_at": assessment.started_at.isoformat() if assessment.started_at else None,
        "completed_at": assessment.completed_at.isoformat() if assessment.completed_at else None,
        "elapsed_seconds": elapsed_seconds,
        "jobs": {
            "completed": completed,
            "failed": failed,
            "skipped": skipped,
            "pending": pending,
            "running": running,
            "total": len(jobs),
        },
        "job_details": [
            {
                "id": j.id,
                "module": j.module_name,
                "tool": j.tool_name,
                "exit_code": j.exit_code,
                "status": j.status,
                "started_at": j.started_at.isoformat() if j.started_at else None,
                "completed_at": j.completed_at.isoformat() if j.completed_at else None,
                "duration_seconds": j.duration_seconds,
                "error_code": job_error_code(j),
                "operations": public_operations(j),
                "result_summary": mapping_summary(j.configuration_snapshot),
                "reconciliation": _safe_job_reconciliation(j),
                "error": public_message(j.error_message) if j.error_message else None,
            }
            for j in jobs
        ],
        "live_counts": live_counts,
        "liveness": {
            "backend_healthy": True,
            "worker_alive": is_live,
            "last_heartbeat_at": runtime.get("last_heartbeat_at"),
            "last_result_at": last_result_at,
            "last_activity_at": last_activity_at,
            "current_tool": runtime.get("current_tool"),
            "current_asset": public_message(str(runtime["current_asset"])) if runtime.get("current_asset") else None,
            "current_step": runtime.get("current_step"),
            "operation_started_at": runtime.get("operation_started_at"),
            "progress_mode": progress_mode,
            "completed_units": completed_units,
            "total_units": total_units,
            "unit_label": runtime.get("unit_label"),
        },
        "last_activity_at": last_activity_at,
        "recent_logs": [
            {
                "id": log.id,
                "assessment_id": log.assessment_id,
                "job_id": log.job_id,
                "event_type": log.event_type,
                "message": public_message(log.message),
                "severity": log.severity,
                "timestamp": log.timestamp.isoformat(),
            }
            for log in recent_logs
        ],
        "is_live": is_live,
    }


@router.get("/assessments/{assessment_id}/progress")
async def get_progress(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Polling endpoint — returns a full progress snapshot with live counts and worker liveness."""
    if not await db.get(Assessment, assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")
    return await _build_progress(assessment_id, db)


@stream_router.websocket("/assessments/{assessment_id}/ws")
async def progress_websocket(assessment_id: str, websocket: WebSocket) -> None:
    """
    WebSocket stream — pushes progress JSON every 2 s while running.
    Closes automatically when the assessment reaches a terminal state.
    """
    await websocket.accept()
    try:
        first_frame = await asyncio.wait_for(websocket.receive_text(), timeout=5)
        token = first_frame or websocket.cookies.get(SESSION_COOKIE_NAME) or ""
        while True:
            await require_auth_token(token)
            async with AsyncSessionLocal() as db:
                snapshot = await _build_progress(assessment_id, db)

            if "error" in snapshot:
                logger.warning("code=WS-4404 assessment=%s", assessment_id)
                await websocket.close(code=4404)
                return
            await websocket.send_text(json.dumps(snapshot, default=str))

            terminal = {
                AssessmentStatus.COMPLETED,
                AssessmentStatus.FAILED,
                AssessmentStatus.CANCELED,
                AssessmentStatus.ARCHIVED,
            }
            if websocket.query_params.get("watch") != "1":
                terminal.add(AssessmentStatus.PENDING)
            if snapshot.get("status") in terminal:
                await websocket.close()
                return

            await asyncio.sleep(2)

    except (TimeoutError, HTTPException, KeyError):
        logger.warning("code=WS-4401 assessment=%s", assessment_id)
        await websocket.close(code=4401)
    except WebSocketDisconnect:
        logger.info("WebSocket disconnected for assessment %s", assessment_id)
    except Exception as exc:
        logger.error("code=WS-1011 assessment=%s exception=%s", assessment_id, type(exc).__name__)
        try:
            await websocket.close(code=1011)
        except (RuntimeError, WebSocketDisconnect):
            logger.debug("Activity socket already closed")


@router.get("/assessments/{assessment_id}/activity")
async def activity_history(
    assessment_id: str,
    db: AsyncSession = Depends(get_db),
    severity: Annotated[list[EventSeverity] | None, Query()] = None,
    event_type: Annotated[list[str] | None, Query()] = None,
    phase: Annotated[list[str] | None, Query()] = None,
    tool: Annotated[list[str] | None, Query()] = None,
    asset_id: str | None = Query(None, min_length=1, max_length=36),
    search: str | None = Query(None, min_length=1, max_length=200),
    view: str | None = Query(None, pattern="^(analyst|technical|debug)$"),
    finding_id: str | None = Query(None, min_length=1, max_length=36),
    before: str | None = Query(None, min_length=1, max_length=36),
    since: datetime | None = None,
    until: datetime | None = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
) -> dict:
    if await db.get(Assessment, assessment_id) is None:
        raise HTTPException(404, "Assessment not found")
    event_tool = func.coalesce(ActivityLog.details["tool"].as_string(), ScanJob.tool_name)
    query = select(ActivityLog, ScanJob.module_name, event_tool).outerjoin(
        ScanJob, (ScanJob.id == ActivityLog.job_id) & (ScanJob.assessment_id == assessment_id)
    ).where(ActivityLog.assessment_id == assessment_id)
    filter_pairs: tuple[tuple[Any, Any], ...] = (
        (ActivityLog.severity, severity),
        (ActivityLog.event_type, event_type),
        (ScanJob.module_name, phase),
        (event_tool, tool),
    )
    for column, raw_values in filter_pairs:
        if raw_values:
            values = [raw_values] if isinstance(raw_values, str | EventSeverity) else raw_values
            for value in values:
                if isinstance(value, str) and not (1 <= len(value) <= 100):
                    raise HTTPException(422, "Invalid activity filter value")
            query = query.where(column == values[0] if len(values) == 1 else column.in_(values))
    if isinstance(finding_id, str) and finding_id:
        query = query.where(ActivityLog.details["finding_id"].as_string() == finding_id)
    if isinstance(asset_id, str) and asset_id:
        query = query.where(ActivityLog.details["asset_id"].as_string() == asset_id)
    if isinstance(search, str) and search.strip():
        term = f"%{search.strip()}%"
        query = query.where(or_(ActivityLog.message.ilike(term), ActivityLog.event_type.ilike(term)))
    if isinstance(view, str) and view == "analyst":
        query = query.where(ActivityLog.event_type.notin_(_DEBUG_EVENT_TYPES))

    def utc(value: datetime) -> datetime:
        return value.astimezone(UTC).replace(tzinfo=None) if value.tzinfo else value

    if since and until and utc(since) > utc(until):
        raise HTTPException(422, "Start time must precede end time")
    if since:
        query = query.where(ActivityLog.timestamp >= utc(since))
    if until:
        query = query.where(ActivityLog.timestamp <= utc(until))
    if before:
        anchor = await db.get(ActivityLog, before)
        if skip or anchor is None or anchor.assessment_id != assessment_id:
            raise HTTPException(422, "Invalid activity cursor")
        query = query.where(tuple_(ActivityLog.timestamp, ActivityLog.id) < (anchor.timestamp, anchor.id))
    rows = (await db.execute(query.order_by(
        ActivityLog.timestamp.desc(), ActivityLog.id.desc()
    ).offset(skip).limit(limit + 1))).all()
    return {
        "has_more": len(rows) > limit,
        "items": [
            {"id": log.id, "assessment_id": log.assessment_id, "job_id": log.job_id,
             "details": log.details, "event_type": log.event_type, "timestamp": log.timestamp,
             "severity": log.severity, "message": public_message(log.message),
             "phase": module, "tool": tool_name}
            for log, module, tool_name in rows[:limit]
        ],
    }
