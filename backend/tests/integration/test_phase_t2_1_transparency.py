"""PHASE-T2.1 tests: structured activity events, heartbeat liveness, tech/endpoint reconciliation, and live counts."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import AsyncClient

from backend.core.event_manager import EventManager
from backend.core.job_manager import JobManager
from backend.core.orchestrator import AssessmentOrchestrator
from backend.database.models import (
    Assessment,
    Asset,
    Environment,
    Finding,
    ScanJob,
    ScanProfile,
    Severity,
    Technology,
    ValidationStatus,
)
from backend.modules.mapping.endpoint_mapper import DiscoveredEndpoint
from backend.modules.reconnaissance.live_host_detection import LiveHostResult
from backend.modules.reconnaissance.technology_detection import TechnologyDetection


def test_job_manager_runtime_heartbeat_lifecycle() -> None:
    jm = JobManager(max_concurrent=1)
    assert jm.get_runtime_state("job-1") == {}
    jm.update_runtime_state(
        "job-1",
        current_tool="katana",
        current_asset="https://app.example.com",
        completed_units=1,
        total_units=3,
        unit_label="assets",
    )
    snap = jm.get_runtime_state("job-1")
    assert snap["last_heartbeat_at"]
    assert snap["current_tool"] == "katana"
    assert snap["completed_units"] == 1 and snap["total_units"] == 3


@pytest.mark.asyncio
async def test_progress_live_counts_liveness_and_activity_filters(client: AsyncClient, db_session) -> None:
    a = Assessment(
        assessment_code="VAPT-T21-LIVE",
        name="Live Console Test",
        organization="Lab",
        target_url="https://app.example.com",
        environment=Environment.STAGING,
        scan_profile=ScanProfile.STANDARD,
        authorization_confirmed=True,
    )
    db_session.add(a)
    await db_session.flush()

    asset = Asset(
        assessment_id=a.id,
        asset_type="http_service",
        asset_value="https://app.example.com",
        canonical_key="http_service:https://app.example.com",
        scope_status="in_scope",
        is_primary=True,
        reachable=True,
    )
    db_session.add(asset)
    await db_session.flush()

    db_session.add(Technology(assessment_id=a.id, asset_id=asset.id, technology_name="Nginx", normalized_name="nginx", version="1.24.0"))
    db_session.add(Finding(assessment_id=a.id, finding_code="VAPT-001", title="Missing HSTS", severity=Severity.LOW, validation_status=ValidationStatus.POTENTIAL, affected_endpoint="https://app.example.com"))
    job = ScanJob(
        assessment_id=a.id,
        module_name="technology_detection",
        configuration_snapshot={
            "detections_total": 9,
            "tech_reconciliation": {
                "assets_fingerprinted": 1,
                "raw_detections": 9,
                "merged_in_batch": 5,
                "merged_existing": 3,
                "saved_new": 1,
                "total_linked": 1,
                "unreconciled": 0,
                "detected_technologies": ["Nginx 1.24.0"],
            },
        },
    )
    db_session.add(job)
    await db_session.flush()

    events = EventManager(db_session, a.id, job.id)
    await events.log(
        "tech_detection_results",
        "Identified 1 technology (Nginx 1.24.0) from 9 raw detections",
        asset_id=asset.id,
        record_type="technology",
        counts={"raw": 9, "saved": 1, "merged_in_batch": 5, "merged_existing": 3},
    )
    await events.log("phase_start_3", "[3/8] Starting: Technology Detection")

    prog = (await client.get(f"/api/v1/assessments/{a.id}/progress")).json()
    assert prog["live_counts"]["assets_total"] == 1
    assert prog["live_counts"]["technologies_total"] == 1
    assert prog["live_counts"]["raw_tech_detections"] == 9
    assert prog["live_counts"]["findings_total"] == 1
    assert prog["live_counts"]["findings_potential"] == 1
    assert prog["liveness"]["backend_healthy"] is True
    assert prog["liveness"]["progress_mode"] == "indeterminate"

    # Analyst view hides low-signal phase_start boilerplate
    analyst = (await client.get(f"/api/v1/assessments/{a.id}/activity?view=analyst")).json()["items"]
    assert len(analyst) == 1
    assert analyst[0]["details"]["counts"]["raw"] == 9
    assert analyst[0]["details"]["asset_id"] == asset.id

    # Search and asset_id filters work
    searched = (await client.get(f"/api/v1/assessments/{a.id}/activity?search=Nginx&asset_id={asset.id}")).json()["items"]
    assert len(searched) == 1


@pytest.mark.asyncio
async def test_phase3_and_phase4_record_reconciled_counts(db_session, public_dns, monkeypatch) -> None:
    monkeypatch.setattr(db_session, "commit", db_session.flush)
    a = Assessment(
        assessment_code="VAPT-T21-REC",
        name="Reconciliation Test",
        organization="Lab",
        target_url="https://app.example.com",
        environment=Environment.STAGING,
        scan_profile=ScanProfile.STANDARD,
        authorization_confirmed=True,
    )
    db_session.add(a)
    await db_session.flush()
    asset = Asset(
        assessment_id=a.id,
        asset_type="http_service",
        asset_value="https://app.example.com",
        canonical_key="http_service:https://app.example.com",
        scope_status="in_scope",
        is_primary=True,
        reachable=True,
    )
    job3 = ScanJob(assessment_id=a.id, module_name="technology_detection")
    job4 = ScanJob(assessment_id=a.id, module_name="endpoint_mapping")
    db_session.add_all([asset, job3, job4])
    await db_session.flush()

    orch = AssessmentOrchestrator(a.id, MagicMock())
    orch._planned_assets = [asset]
    orch._cached_host_results = [
        (asset.id, LiveHostResult(url="https://app.example.com", reachable=True, status_code=200, response_headers={"Server": "nginx/1.24"}, webserver="nginx/1.24", technologies=["nginx:1.24"]))
    ]
    events = MagicMock()
    events.log = AsyncMock()
    events.gaps = []
    scope_snapshot = [{"scope_type": "hostname", "scope_value": "app.example.com", "is_allowed": True}]

    with (
        patch("backend.core.safe_http.safe_get", new_callable=AsyncMock, return_value=(None, [], "mocked")),
        patch("backend.modules.reconnaissance.technology_detection.detect_from_body", return_value=[
            TechnologyDetection(name="nginx", category="Web Server", version="1.24", confidence="low", evidence="dup", detection_source="body_pattern")
        ]),
        patch("backend.modules.mapping.endpoint_mapper.map_endpoints", new_callable=AsyncMock, return_value=([
            DiscoveredEndpoint("https://app.example.com/a", "/a", "GET", 200, None, {}, "katana"),
            DiscoveredEndpoint("https://app.example.com/b", "/b", "GET", 200, None, {}, "html_link"),
        ], None)),
    ):
        await orch._phase_technology_detection(db_session, job3, a, scope_snapshot, events)
        await orch._phase_endpoint_mapping(db_session, job4, a, scope_snapshot, events)

    assert job3.configuration_snapshot is not None
    rec = job3.configuration_snapshot["tech_reconciliation"]
    assert rec["raw_detections"] >= 2
    assert rec["merged_in_batch"] >= 1
    assert rec["saved_new"] >= 1
    assert rec["unreconciled"] == 0

    assert job4.configuration_snapshot is not None
    sb = job4.configuration_snapshot["source_breakdown"]
    assert sb["katana"]["returned"] == 1 and sb["katana"]["saved"] == 1
    assert sb["native_mapper"]["returned"] == 1 and sb["native_mapper"]["saved"] == 1
    ops = {r["scanner"]: r for r in job4.configuration_snapshot["scanner_records"]}
    assert ops["katana"]["parsed_count"] == 1 and ops["katana"]["accepted_count"] == 1 and ops["katana"]["saved_count"] == 1
