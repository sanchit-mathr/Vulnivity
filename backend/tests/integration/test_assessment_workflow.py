"""Local workflow checks. No test submits a live assessment."""
import asyncio
from datetime import datetime, timezone

import pytest

from backend.core.auth import require_auth
from backend.core.job_manager import get_job_manager
from backend.core.orchestrator import AssessmentOrchestrator
from backend.core.recovery import recover_stale_jobs
from backend.core.scope_manager import ScopeManager, ScopeValidationError
from backend.database.models import Assessment, AssessmentStatus, JobStatus, ScanJob
from backend.main import app

pytestmark = pytest.mark.asyncio
BASE = "/api/v1/assessments"
DATA = {"name": "Review", "organization": "Local", "target_url": "https://Example.COM/"}


async def create(client, **changes):
    response = await client.post(BASE, json={**DATA, **changes})
    assert response.status_code == 201, response.text
    return BASE + "/" + response.json()["id"]


@pytest.mark.parametrize("change", [
    {"name": " "}, {"target_url": "https://"}, {"target_url": "http://user:secret@example.com"},
    {"target_url": "https://example.com:99999"}, {"scan_profile": "invalid"},
    {"scope_entries": [{"scope_type": "hostname", "scope_value": "https://example.com"}]},
    {"scope_entries": [{"scope_type": "cidr", "scope_value": "invalid"}]},
    {"scope_entries": [{"scope_type": "exclusion", "scope_value": "example.com"}]},
    {"scope_entries": [{"scope_type": "exclusion", "scope_value": "/"}]},
    {"scope_entries": [{"scope_type": "url_path", "scope_value": "/../"}]},
])
async def test_invalid_creation(client, change):
    assert (await client.post(BASE, json={**DATA, **change})).status_code == 422


async def test_saved_scope_and_profile(client):
    path = await create(client, scan_profile="standard", authorization_confirmed=True)
    item = (await client.get(path)).json()
    assert item["target_url"] == "https://example.com/"
    assert item["scan_profile"] == "standard"
    scope = ScopeManager(item["scope_entries"])
    assert scope.is_in_scope(item["target_url"])
    assert not scope.is_in_scope("https://child.example.com/")
    exclude = {"scope_type": "exclusion", "scope_value": "/private"}
    assert (await client.post(path + "/scope", json=exclude)).status_code == 201
    assert (await client.post(path + "/scope", json=exclude)).status_code == 409
    item = (await client.get(path)).json()
    assert not item["authorization_confirmed"]
    assert (await client.post(path + "/scans")).status_code == 403
    scope = ScopeManager(item["scope_entries"])
    assert not scope.is_in_scope("https://example.com/%70rivate/data")
    assert scope.is_in_scope("https://example.com/public")
    assert (await client.patch(path, json={"authorization_confirmed": True})).json()["authorization_confirmed"]
    assert not (await client.patch(path, json={"scan_profile": "passive"})).json()["authorization_confirmed"]
    assert (await client.patch(path, json={"status": "completed"})).status_code == 422


async def test_persisted_settings_and_pagination(client):
    assert (await client.put("/api/v1/settings/default_scan_profile?value=standard")).status_code == 200
    assert (await client.put("/api/v1/settings/default_scan_profile?value=bad")).status_code == 422
    first = await create(client)
    assert (await client.get(first)).json()["scan_profile"] == "standard"
    second = await create(client, scan_profile="passive")
    assert (await client.get(second)).json()["scan_profile"] == "passive"
    pages = [(await client.get(BASE, params={"limit": 1, "skip": i})).json() for i in range(2)]
    assert pages[0]["total"] == pages[1]["total"] >= 2
    assert pages[0]["items"][0]["id"] != pages[1]["items"][0]["id"]


async def test_unauthenticated_access(client, monkeypatch):
    monkeypatch.delitem(app.dependency_overrides, require_auth)
    for method, path in [("GET", BASE), ("POST", BASE), ("GET", BASE + "/unknown"),
                         ("DELETE", BASE + "/unknown"), ("POST", BASE + "/unknown/scans"),
                         ("POST", "/api/v1/scans/unknown/cancel")]:
        assert (await client.request(method, path)).status_code == 401


async def running(client, db):
    path = await create(client, authorization_confirmed=True)
    item = await db.get(Assessment, path.split("/")[-1])
    item.status = AssessmentStatus.RUNNING
    item.started_at = datetime.now(timezone.utc)
    job = ScanJob(assessment_id=item.id, module_name="orchestrator",
                  status=JobStatus.RUNNING, started_at=item.started_at)
    db.add(job)
    await db.flush()
    return path, item, job


async def test_lifecycle_guards_and_cancellation(client, db_session):
    path, item, job = await running(client, db_session)
    for method, suffix in [("POST", "/scans"), ("POST", "/reschedule"), ("DELETE", "")]:
        assert (await client.request(method, path + suffix)).status_code == 409
    assert (await client.patch(path, json={"name": "changed"})).status_code == 409
    assert (await client.post(path + "/scope", json={"scope_type": "hostname",
                                                     "scope_value": "new.example.com"})).status_code == 409
    url = "/api/v1/scans/" + job.id + "/cancel"
    assert (await client.post(url)).status_code == 409
    assert item.status == AssessmentStatus.RUNNING
    manager = get_job_manager()
    assert await manager.submit(job.id, asyncio.Event().wait())
    await asyncio.sleep(0)
    assert (await client.post(url)).json()["status"] == "canceled"
    assert not manager.is_running(job.id)
    assert (await client.get(path)).json()["status"] == "canceled"
    assert (await client.post(url)).status_code == 409
    assert (await client.post(path + "/scans")).status_code == 409


async def test_interruption_is_terminal(client, db_session, monkeypatch):
    path, item, job = await running(client, db_session)
    monkeypatch.setattr(db_session, "commit", db_session.flush)
    assert await recover_stale_jobs(db_session) == 2
    assert job.status == JobStatus.FAILED
    db_session.expire_all()
    assert (await client.get(path)).json()["status"] == "failed"
    assert (await client.get(path + "/progress")).json()["elapsed_seconds"] >= 0
    assert (await client.delete(path)).status_code == 409


async def test_scope_failure_not_success(client, db_session, monkeypatch):
    path, item, job = await running(client, db_session)
    monkeypatch.setattr(db_session, "commit", db_session.flush)

    async def deny(*args):
        raise ScopeValidationError("Review required")

    engine = AssessmentOrchestrator(item.id, None, job.id)
    monkeypatch.setattr(engine, "_phase_scope_validation", deny)
    await engine._execute(db_session)
    assert job.status == JobStatus.FAILED
    assert (await client.get(path)).json()["status"] == "failed"


async def test_report_defaults_and_history_protection(client, db_session, tmp_path, monkeypatch):
    from backend.config import settings
    monkeypatch.setattr(settings, "reports_dir", tmp_path)
    monkeypatch.setattr(db_session, "commit", db_session.flush)
    for key, value in (("report_organization", "TestOrg"), ("report_classification", "Internal")):
        assert (await client.put(f"/api/v1/settings/{key}", params={"value": value})).status_code == 200
    path = await create(client)
    response = await client.post(path + "/reports", json={"report_type": "executive_summary"})
    assert response.status_code == 201, response.text
    report = response.json()
    assert report["metadata_"]["classification"] == "Internal"
    assert report["metadata_"]["organization_override"] == "TestOrg"
    assert (await client.delete(path)).status_code == 409
    assert (await client.get("/api/v1/reports/" + report["id"] + "/download")).status_code == 200


async def test_reopen_completed_preserves_history(client, db_session):
    path, item, job = await running(client, db_session)
    item.status = AssessmentStatus.COMPLETED
    job.status = JobStatus.COMPLETED
    await db_session.flush()
    assert (await client.post("/api/v1/scans/" + job.id + "/cancel")).status_code == 409
    assert (await client.post(path + "/scans")).status_code == 409
    assert (await client.post(path + "/reschedule")).status_code == 409
    assert (await client.get(path)).json()["status"] == "completed"
    assert (await client.get(path + "/progress")).json()["jobs"]["total"] == 1


async def test_activity_cursor_and_isolation(client, db_session):
    from backend.core.event_manager import EventManager
    from backend.database.models import ActivityLog
    path = await create(client)
    aid = path.split("/")[-1]
    other = await create(client)
    stamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    db_session.add_all(ActivityLog(assessment_id=aid, timestamp=stamp, event_type="review",
                                   severity="info", message="Recorded review") for _ in range(105))
    await db_session.flush()
    url = path + "/activity"
    query = {"event_type": "review", "limit": 100, "since": "2025-12-31T19:00:00-05:00",
             "until": "2026-01-01T00:00:00Z"}
    first = (await client.get(url, params=query)).json()
    assert len(first["items"]) == 100 and first["has_more"]
    anchor = first["items"][-1]["id"]
    await EventManager(db_session, aid).log("review", "Later event")
    second = (await client.get(url, params={**query, "before": anchor})).json()
    ids = [row["id"] for row in first["items"] + second["items"]]
    assert len(set(ids)) == 105 and ids == sorted(ids, reverse=True)
    assert not second["has_more"]
    assert (await client.get(other + "/activity", params={"before": anchor})).status_code == 422
    assert (await client.get(url, params={"since": "2026-01-02", "until": "2026-01-01"})).status_code == 422


async def test_event_job_link_and_safe_fields(client, db_session):
    from backend.core.event_manager import EventManager
    path, item, job = await running(client, db_session)
    other = await create(client)
    events = EventManager(db_session, item.id, job.id)
    with pytest.raises(ValueError):
        await EventManager(db_session, other.split("/")[-1], job.id).log("review", "Wrong job")
    with pytest.raises(ValueError):
        await events.log("invalid type", "Invalid")
    with pytest.raises(ValueError):
        await events.log("review", "Invalid", result_count=-1)
    await events.log("review", "https://private@example.invalid/path?token=private", result_count=0)
    row = (await client.get(path + "/activity?phase=orchestrator")).json()["items"][0]
    assert row["assessment_id"] == item.id and row["job_id"] == job.id
    assert row["details"]["result_count"] == 0 and row["details"]["exit_code"] is None
    assert row["details"]["status"] == "running"
    assert "private" not in row["message"]
    snapshot = (await client.get(path + "/progress")).json()
    assert snapshot["recent_logs"][-1]["id"] == row["id"]
    assert snapshot["last_activity_at"] == row["timestamp"]
    assert (await client.get(other + "/activity?event_type=review")).json()["items"] == []
