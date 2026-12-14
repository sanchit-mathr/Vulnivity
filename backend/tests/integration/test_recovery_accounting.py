"""Application accounting only. No target requests or external processes."""
import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.core.orchestrator import AssessmentOrchestrator, PhaseSkipped
from backend.database.database import Base
from backend.database.models import (
    Assessment, AssessmentStatus, Environment, JobStatus, ScanJob, ScanProfile,
)
from backend.reporting.report_data import build_report_data
from backend.reporting.templates.executive_summary_section import build_executive_summary


@pytest.mark.asyncio
@pytest.mark.parametrize("case,child,parent", [
    ("completed", "completed", "completed"),
    ("failed", "failed", "failed"),
    ("exit", "failed", "failed"),
    ("timeout", "failed", "failed"),
    ("skipped", "skipped", "failed"),
    ("unavailable", "skipped", "failed"),
    ("canceled", "canceled", "canceled"),
    ("exception", "failed", "failed"),
    ("empty", "failed", "failed"),
])
async def test_reopened_job(tmp_path, monkeypatch, case, child, parent):
    url = f"sqlite+aiosqlite:///{(tmp_path / 'state.db').as_posix()}"
    engine = create_async_engine(url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    aid, jid = str(uuid4()), str(uuid4())
    async with factory() as db:
        db.add(Assessment(id=aid, assessment_code="TST-ACCOUNT", name="Lifecycle",
                          organization="Test", target_url="https://example.invalid",
                          environment=Environment.STAGING, status=AssessmentStatus.RUNNING,
                          scan_profile=ScanProfile.PASSIVE, authorization_confirmed=True))
        db.add(ScanJob(id=jid, assessment_id=aid, module_name="orchestrator",
                       status=JobStatus.RUNNING, started_at=datetime.now(timezone.utc)))
        await db.commit()

    runner = AssessmentOrchestrator(aid, factory, jid)

    async def phase(db, job, *args):
        if job.module_name != "vulnerability_assessment":
            return
        if case == "exit":
            job.exit_code = 17
        elif case == "failed":
            raise RuntimeError("secret value")
        elif case == "timeout":
            raise asyncio.TimeoutError
        elif case == "skipped":
            raise PhaseSkipped("No coverage")
        elif case == "canceled":
            raise asyncio.CancelledError

    for key in dir(runner):
        if key.startswith("_phase_") and key != "_phase_validation_review":
            if key == "_phase_vulnerability_assessment" and case in {"unavailable", "exception", "empty"}:
                continue
            monkeypatch.setattr(runner, key, phase)

    if case in {"unavailable", "exception", "empty"}:
        from backend.integrations import zap_adapter, nuclei_adapter, testssl_adapter

        def result(*args):
            if case == "exception":
                raise RuntimeError("secret value")
            return []

        adapter = SimpleNamespace(
            check_availability=lambda: SimpleNamespace(
                available=case != "unavailable", error_code="ZAP-DISCOVERY-002",
                error="Installed but not identified by the assessment check."),
            start_daemon=lambda: None, run_passive_scan=result,
        )
        monkeypatch.setattr(zap_adapter, "ZapAdapter", lambda: adapter)
        unavailable = SimpleNamespace(check_availability=lambda: SimpleNamespace(
            available=False, error="unavailable"))
        monkeypatch.setattr(nuclei_adapter, "NucleiAdapter", lambda: unavailable)
        monkeypatch.setattr(testssl_adapter, "TestSSLAdapter", lambda: unavailable)

    await runner.run()
    await engine.dispose()
    reopened = create_async_engine(url)
    async with async_sessionmaker(reopened)() as db:
        item = await db.get(Assessment, aid)
        root = await db.get(ScanJob, jid)
        job = (await db.scalars(select(ScanJob).where(
            ScanJob.module_name == "vulnerability_assessment"))).one()
        assert item.status.value == root.status.value == parent
        assert job.status.value == child
        assert item.completed_at and root.completed_at and job.completed_at and job.started_at
        assert job.configuration_snapshot["parent_job_id"] == jid
        if child != "completed":
            assert job.error_message and root.error_message
            assert "secret value" not in job.error_message
        if case == "exit":
            assert job.exit_code == 17
        from backend.api.routes.progress import _build_progress
        from backend.api.routes.scans import get_scan_job, list_scan_jobs
        progress = await _build_progress(aid, db)
        detail = next(row for row in progress["job_details"] if row["id"] == job.id)
        expected = {
            "unavailable": "ZAP-DISCOVERY-002", "timeout": "PHASE-TIMEOUT",
            "skipped": "PHASE-SKIPPED", "canceled": "JOB-CANCELED",
            "failed": "PHASE-UNEXPECTED", "completed": None,
        }.get(case, "PHASE-FAILED")
        assert detail["error_code"] == expected
        assert (await get_scan_job(job.id, db))["error_code"] == expected
        listing = await list_scan_jobs(aid, db)
        assert next(row for row in listing["jobs"] if row["id"] == job.id)["error_code"] == expected
        from backend.database.models import ActivityLog
        outcomes = (await db.scalars(select(ActivityLog).where(
            ActivityLog.job_id == job.id, ActivityLog.event_type == "tool_outcome"
        ).order_by(ActivityLog.timestamp))).all()
        assert len(outcomes) == len(detail["operations"])
        if outcomes:
            from backend.api.routes.progress import activity_history
            selected = outcomes[0].details["tool"]
            page = await activity_history(
                aid, db, event_type="tool_outcome", phase=None, tool=selected,
                finding_id=None, before=None, skip=0, limit=100,
            )
            assert page["items"]
            assert all(row["tool"] == selected for row in page["items"])
            assert outcomes[0].id in {row["id"] for row in page["items"]}
        for event, operation in zip(outcomes, detail["operations"]):
            for key in ("status", "tool", "error_code", "exit_code", "result_count"):
                assert event.details[key] == operation[key]
            assert "secret value" not in event.message
        if case == "unavailable":
            assert detail["error"] == "Installed but not identified by the assessment check."
            assert job.configuration_snapshot["scanner_records"][0]["error_code"] == expected
            assert detail["operations"][0]["error_code"] == expected
        if case == "exception":
            assert detail["operations"][0]["error_code"] == "OP-FAILED"
            assert "secret value" not in str(detail["operations"])
            assert all("scanner_raw" not in op for op in detail["operations"])
        report = await build_report_data(db, aid, "TEST", "executive_summary", 1, "QA")
        if case != "canceled":
            assert report.coverage_entries
            assert {row["status"] for row in report.coverage_entries} == {"not_assessed"}
        paragraphs = [f.getPlainText() for f in build_executive_summary(report)
                      if hasattr(f, "getPlainText")]
        assert any(f"Vulnerability Assessment — {child}" in line for line in paragraphs)
        if case in {"unavailable", "exception", "empty"}:
            first = report.tools_used[0]
            assert first["name"] == "zap" and first["job_id"] == job.id
            assert first["status"] == {"unavailable": "unavailable", "exception": "failed",
                                       "empty": "returned"}[case]
            assert first["result_count"] == (0 if case == "empty" else None)
        else:
            assert report.tools_used == []
    await reopened.dispose()

@pytest.mark.asyncio
@pytest.mark.parametrize("rejected", [False, True])
async def test_submission_visible_to_separate_session(tmp_path, monkeypatch, rejected):
    from fastapi import HTTPException
    from backend.api.routes import scans
    from backend.core.job_manager import JobManager
    from backend.database.models import ScopeEntry, ScopeType

    engine = create_async_engine(f"sqlite+aiosqlite:///{(tmp_path / 'submit.db').as_posix()}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    manager = JobManager(max_concurrent=1)
    monkeypatch.setattr(scans, "AsyncSessionLocal", factory)
    monkeypatch.setattr(scans, "get_job_manager", lambda: manager)
    aid = str(uuid4())
    if rejected:
        await manager.submit("busy", asyncio.Event().wait())

    async def local_phase(self, db, job, *args):
        if job.module_name == "scope_validation":
            raise PhaseSkipped("Local lifecycle check")

    for key in dir(AssessmentOrchestrator):
        if key.startswith("_phase_"):
            monkeypatch.setattr(AssessmentOrchestrator, key, local_phase)

    async with factory() as db:
        db.add(Assessment(id=aid, assessment_code="TST-SUBMIT", name="Submission",
                          organization="Test", target_url="https://example.invalid",
                          environment=Environment.STAGING, status=AssessmentStatus.PENDING,
                          scan_profile=ScanProfile.PASSIVE, authorization_confirmed=True,
                          scope_entries=[ScopeEntry(scope_type=ScopeType.HOSTNAME,
                                                    scope_value="example.invalid", is_allowed=True)]))
        await db.commit()
        if rejected:
            with pytest.raises(HTTPException) as error:
                await scans.start_scan(aid, db)
            assert error.value.status_code == 503
            await manager.cancel("busy")
            await manager.wait_for("busy", timeout=3)
        else:
            response = await scans.start_scan(aid, db)
            await manager.wait_for(response["job_id"], timeout=5)
    async with factory() as db:
        item = await db.get(Assessment, aid)
        root = (await db.scalars(select(ScanJob).where(ScanJob.module_name == "orchestrator"))).one()
        assert root.status == JobStatus.FAILED and root.error_message
        assert item.status == (AssessmentStatus.PENDING if rejected else AssessmentStatus.FAILED)
        if not rejected:
            assert (await db.scalars(select(ScanJob).where(ScanJob.status == JobStatus.SKIPPED))).one()
    await engine.dispose()


def test_report_keeps_repeated_attempts_and_unknown_counts():
    from backend.reporting.report_data import _derive_tools_used

    rows = [ScanJob(id=str(uuid4()), module_name="local", tool_name="local",
                    status=status, exit_code=code)
            for status, code in [(JobStatus.FAILED, 1), (JobStatus.COMPLETED, 0)]]
    tools = _derive_tools_used(rows)
    assert [t["status"] for t in tools] == ["failed", "completed"]
    assert [t["exit_code"] for t in tools] == [1, 0]
    assert all(t["result_count"] is None for t in tools)
