"""Unit tests for the 1-minute worker responsiveness watchdog."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from backend.core.job_manager import JobManager
from backend.database.models import (
    ActivityLog,
    Assessment,
    AssessmentStatus,
    Environment,
    JobStatus,
    ScanJob,
    ScanProfile,
)


def _session_factory(db_session):
    @asynccontextmanager
    async def _ctx():
        yield db_session

    return _ctx


async def _seed_running_assessment(db_session, *, code: str, age_seconds: float):
    started = datetime.now(UTC) - timedelta(seconds=age_seconds)
    assessment = Assessment(
        assessment_code=code,
        name=f"Watchdog {code}",
        organization="Lab Org",
        target_url="https://example.com",
        environment=Environment.STAGING,
        scan_profile=ScanProfile.PASSIVE,
        status=AssessmentStatus.RUNNING,
        authorization_confirmed=True,
        started_at=started,
    )
    db_session.add(assessment)
    await db_session.flush()

    orch = ScanJob(
        assessment_id=assessment.id,
        module_name="orchestrator",
        status=JobStatus.RUNNING,
        started_at=started,
    )
    phase = ScanJob(
        assessment_id=assessment.id,
        module_name="configuration_assessment",
        status=JobStatus.RUNNING,
        started_at=started,
    )
    db_session.add_all([orch, phase])
    await db_session.flush()
    return assessment, orch, phase


@pytest.mark.asyncio
async def test_watchdog_recovers_orphaned_running_assessment(db_session, monkeypatch) -> None:
    monkeypatch.setattr(db_session, "commit", db_session.flush)
    assessment, orch, phase = await _seed_running_assessment(
        db_session, code="VAPT-WD-1", age_seconds=45
    )

    jm = JobManager()
    stats = await jm.run_watchdog_tick(_session_factory(db_session), grace_seconds=10.0)
    assert stats == {"recovered": 1, "warned": 0}
    assert assessment.status == AssessmentStatus.FAILED
    assert orch.status == JobStatus.FAILED
    assert phase.status == JobStatus.FAILED
    assert orch.configuration_snapshot["error_code"] == "JOB-ORPHANED"

    logs = (
        await db_session.execute(
            select(ActivityLog).where(
                ActivityLog.assessment_id == assessment.id,
                ActivityLog.event_type == "worker_watchdog_recovered",
            )
        )
    ).scalars().all()
    assert len(logs) == 1

    # Idempotent on subsequent ticks
    stats_again = await jm.run_watchdog_tick(_session_factory(db_session), grace_seconds=10.0)
    assert stats_again == {"recovered": 0, "warned": 0}


@pytest.mark.asyncio
async def test_watchdog_respects_grace_window_for_new_jobs(db_session, monkeypatch) -> None:
    monkeypatch.setattr(db_session, "commit", db_session.flush)
    assessment, orch, _phase = await _seed_running_assessment(
        db_session, code="VAPT-WD-2", age_seconds=2
    )

    jm = JobManager()
    stats = await jm.run_watchdog_tick(_session_factory(db_session), grace_seconds=10.0)
    assert stats == {"recovered": 0, "warned": 0}
    assert assessment.status == AssessmentStatus.RUNNING
    assert orch.status == JobStatus.RUNNING


@pytest.mark.asyncio
async def test_watchdog_warns_on_stale_heartbeat_without_killing_live_job(
    db_session, monkeypatch
) -> None:
    monkeypatch.setattr(db_session, "commit", db_session.flush)
    assessment, orch, _phase = await _seed_running_assessment(
        db_session, code="VAPT-WD-3", age_seconds=180
    )

    jm = JobManager()
    gate = asyncio.Event()

    async def _worker() -> None:
        await gate.wait()

    await jm.submit(orch.id, _worker())
    try:
        stale_ts = (datetime.now(UTC) - timedelta(seconds=120)).isoformat()
        jm._runtime_state[orch.id] = {"last_heartbeat_at": stale_ts}

        stats = await jm.run_watchdog_tick(
            _session_factory(db_session),
            stale_heartbeat_seconds=90.0,
            grace_seconds=10.0,
        )
        assert stats == {"recovered": 0, "warned": 1}
        assert assessment.status == AssessmentStatus.RUNNING
        assert jm.is_running(orch.id) is True

        # Second tick while still stale does not spam duplicate warnings
        stats2 = await jm.run_watchdog_tick(
            _session_factory(db_session),
            stale_heartbeat_seconds=90.0,
            grace_seconds=10.0,
        )
        assert stats2 == {"recovered": 0, "warned": 0}

        # Once heartbeat recovers, warning flag clears
        jm.update_runtime_state(orch.id)
        await jm.run_watchdog_tick(
            _session_factory(db_session),
            stale_heartbeat_seconds=90.0,
            grace_seconds=10.0,
        )
        assert orch.id not in jm._stale_warned
    finally:
        gate.set()
        await jm.wait_for(orch.id, timeout=2.0)
