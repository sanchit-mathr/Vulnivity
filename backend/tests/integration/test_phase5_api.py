"""Integration tests for Phase 5 API endpoints."""

from datetime import UTC

import pytest
from httpx import AsyncClient


async def _make_assessment_with_finding(client: AsyncClient) -> tuple[str, str]:
    """Create assessment + finding, return (assessment_id, finding_id)."""
    a_resp = await client.post("/api/v1/assessments", json={
        "name": "Phase5 Test",
        "organization": "Test",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    })
    aid = a_resp.json()["id"]

    f_resp = await client.post("/api/v1/findings", json={
        "assessment_id": aid,
        "title": "Test Finding for Evidence",
        "severity": "medium",
        "affected_endpoint": "https://example.com/test",
        "discovered_by": "manual",
    })
    fid = f_resp.json()["id"]
    return aid, fid


@pytest.mark.asyncio
async def test_add_text_evidence(client: AsyncClient):
    aid, fid = await _make_assessment_with_finding(client)

    resp = await client.post(
        f"/api/v1/findings/{fid}/evidence",
        data={
            "evidence_type": "manual_note",
            "description": "Test note",
            "content": "HTTP/1.1 200 OK\r\nContent-Type: text/html",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["evidence_type"] == "manual_note"
    assert data["finding_id"] == fid


@pytest.mark.asyncio
async def test_list_evidence(client: AsyncClient):
    aid, fid = await _make_assessment_with_finding(client)

    # Add two evidence items
    for i in range(2):
        await client.post(
            f"/api/v1/findings/{fid}/evidence",
            data={"evidence_type": "manual_note", "description": f"Note {i}", "content": f"Content {i}"},
        )

    list_resp = await client.get(f"/api/v1/findings/{fid}/evidence")
    assert list_resp.status_code == 200
    items = list_resp.json()
    assert len(items) == 2


@pytest.mark.asyncio
async def test_evidence_404_missing_finding(client: AsyncClient):
    resp = await client.get("/api/v1/findings/nonexistent/evidence")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_retest_finding(client: AsyncClient):
    aid, fid = await _make_assessment_with_finding(client)

    resp = await client.post(
        f"/api/v1/findings/{fid}/retest?retest_status=fixed&notes=Verified+fixed+in+v2.1"
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["retest_status"] == "fixed"


@pytest.mark.asyncio
async def test_retest_invalid_status(client: AsyncClient):
    aid, fid = await _make_assessment_with_finding(client)
    resp = await client.post(f"/api/v1/findings/{fid}/retest?retest_status=invalid_value")
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_cve_kev_status(client: AsyncClient):
    resp = await client.get("/api/v1/cve/kev-status")
    assert resp.status_code == 200
    data = resp.json()
    assert "available" in data
    assert "entry_count" in data


@pytest.mark.asyncio
async def test_cve_exploited_check(client: AsyncClient):
    resp = await client.get("/api/v1/cve/CVE-2021-44228/exploited")
    assert resp.status_code == 200
    data = resp.json()
    assert "cve_id" in data
    assert "is_known_exploited" in data


@pytest.mark.asyncio
async def test_cve_summary_no_technologies(client: AsyncClient):
    a_resp = await client.post("/api/v1/assessments", json={
        "name": "CVE Test",
        "organization": "Test",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    })
    aid = a_resp.json()["id"]

    resp = await client.get(f"/api/v1/assessments/{aid}/cve-summary")
    assert resp.status_code == 200
    data = resp.json()
    assert data["results"] == []


@pytest.mark.asyncio
async def test_finding_response_includes_scanner_raw(client: AsyncClient):
    aid, fid = await _make_assessment_with_finding(client)
    resp = await client.get(f"/api/v1/findings/{fid}")
    assert resp.status_code == 200
    data = resp.json()
    assert "scanner_raw" in data


@pytest.mark.asyncio
async def test_manual_finding_create_and_retrieve(client: AsyncClient):
    a_resp = await client.post("/api/v1/assessments", json={
        "name": "Manual Finding Test",
        "organization": "Test",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    })
    aid = a_resp.json()["id"]

    create_resp = await client.post("/api/v1/findings", json={
        "assessment_id": aid,
        "title": "Manual XSS Finding",
        "description": "Reflected XSS in q parameter",
        "severity": "high",
        "confidence": "high",
        "affected_endpoint": "https://example.com/search",
        "affected_parameter": "q",
        "vulnerability_type": "XSS",
        "owasp_mappings": ["A05:2025"],
        "cwe_ids": ["CWE-79"],
        "discovered_by": "manual",
    })
    assert create_resp.status_code == 201
    data = create_resp.json()
    assert data["title"] == "Manual XSS Finding"
    assert data["severity"] == "high"
    assert data["finding_code"].startswith("VAPT-")
    assert data["validation_status"] == "potential"
    assert data["owasp_mappings"] == ["A05:2025"]


@pytest.mark.asyncio
async def test_evidence_file_lifecycle(client, tmp_path, monkeypatch):
    from backend.config import settings

    monkeypatch.setattr(settings, "evidence_dir", tmp_path)
    _, fid = await _make_assessment_with_finding(client)
    path = f"/api/v1/findings/{fid}/evidence"
    for name, data in [("empty.txt", b""), ("invalid.exe", b"invalid")]:
        assert (await client.post(path, files={"file": (name, data)})).status_code == 400
    response = await client.post(path, files={"file": ("résumé.txt", b"review")})
    assert response.status_code == 201
    item = response.json()
    assert item["source"] == "manual_upload"
    assert (tmp_path / item["file_path"]).read_bytes() == b"review"
    assert (await client.get(path)).json() == [item]
    url = "/api/v1/evidence/" + item["id"]
    download = await client.get(url + "/download")
    assert download.content == b"review"
    assert "filename*=UTF-8''r%C3%A9sum%C3%A9.txt" in download.headers["content-disposition"]
    (tmp_path / item["file_path"]).write_bytes(b"modified")
    assert (await client.get(url + "/download")).status_code == 409
    assert (await client.delete(url)).status_code == 204
    assert not (tmp_path / item["file_path"]).exists()
    assert (await client.get(url)).status_code == 404
    assert (await client.post(f"/api/v1/findings/{fid}/capture-evidence")).status_code == 410


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["executive_summary", "full_technical"])
async def test_report_download(client, tmp_path, monkeypatch, kind):
    from backend.config import settings

    monkeypatch.setattr(settings, "reports_dir", tmp_path)
    aid, _ = await _make_assessment_with_finding(client)
    response = await client.post(f"/api/v1/assessments/{aid}/reports", json={"report_type": kind})
    assert response.status_code == 201, response.text
    report = response.json()
    assert report["status"] == "completed"
    pdf = await client.get("/api/v1/reports/" + report["id"] + "/download")
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-")
    assert report["metadata_"]["size_bytes"] == len(pdf.content)
    assert report["metadata_"]["content_type"] == "application/pdf"
    regenerated = await client.post("/api/v1/reports/" + report["id"] + "/regenerate")
    assert regenerated.status_code == 200, regenerated.text
    assert regenerated.json()["report_version"] == report["report_version"] + 1
    original = await client.get("/api/v1/reports/" + report["id"] + "/download")
    assert original.content == pdf.content
    from pathlib import Path
    Path(report["file_path"]).write_bytes(b"modified")
    assert (await client.get("/api/v1/reports/" + report["id"] + "/download")).status_code == 409


@pytest.mark.asyncio
async def test_review_and_retest(client):
    _, fid = await _make_assessment_with_finding(client)
    path = f"/api/v1/findings/{fid}"
    fields = {"title": "Reviewed", "severity": "low", "description": "Details",
              "cvss_score": 3.1, "references": ["https://example.com"], "retest_status": "fixed"}
    assert (await client.patch(path, json=fields)).status_code == 200
    saved = (await client.get(path)).json()
    for key, value in fields.items():
        assert saved[key] == value
    for invalid in ({"cvss_score": 11}, {"cvss_score": -1}, {"title": ""}):
        assert (await client.patch(path, json=invalid)).status_code == 422
    cleared = await client.patch(path, json={"cvss_score": None, "description": ""})
    assert cleared.json()["cvss_score"] is None
    assert cleared.json()["description"] == ""


@pytest.mark.asyncio
async def test_history_is_bounded_and_notes_are_redacted(client):
    import hashlib
    aid, fid = await _make_assessment_with_finding(client)
    other, _ = await _make_assessment_with_finding(client)
    note = await client.post(f"/api/v1/findings/{fid}/evidence", data={
        "content": "Authorization: Basic private\nCookie: private\nhttps://review.invalid/?token=private",
        "description": "password=private",
    })
    assert note.status_code == 201
    assert "private" not in note.text
    item = note.json()
    assert item["source"] == "analyst_note"
    assert item["sanitized"]
    assert item["file_hash"] == hashlib.sha256(item["content"].encode()).hexdigest()
    path = f"/api/v1/assessments/{aid}/activity"
    first = (await client.get(path + "?limit=1")).json()
    assert first["has_more"]
    assert first["items"][0]["event_type"] == "evidence_added"
    second = (await client.get(path + "?skip=1&limit=1")).json()
    assert second["has_more"]
    third = (await client.get(path + "?skip=2&limit=1")).json()
    assert not third["has_more"]
    assert third["items"][0]["event_type"] == "assessment_created"
    assert second["items"][0]["event_type"] == "finding_created"
    assert (await client.get(path + "?severity=info&event_type=evidence_added")).json()["items"] == first["items"]
    assert not (await client.get(path.replace(aid, other) + "?event_type=evidence_added")).json()["items"]
    assert (await client.get(path + "?limit=101")).status_code == 422
    assert (await client.get(path + "?severity=unknown")).status_code == 422
    assert (await client.get(path.replace(aid, "unknown"))).status_code == 404


@pytest.mark.asyncio
async def test_review_page_filters_and_total(client: AsyncClient):
    aid, _ = await _make_assessment_with_finding(client)
    for title in ["Review 100%", "Review 100% again", "Review 1000"]:
        result = await client.post("/api/v1/findings", json={
            "assessment_id": aid, "title": title, "vulnerability_type": "Policy",
            "affected_asset": "Local", "affected_endpoint": "/review", "discovered_by": "Manual",
        })
        assert result.status_code == 201
        assert result.json()["scanner_raw"] is None
    params: dict[str, str | int] = dict(search="100%", assessment_id=aid, category="policy", asset="local",
                  endpoint="review", source="manual", limit=1)
    pages = [(await client.get("/api/v1/findings", params={**params, "skip": i})).json()
             for i in range(3)]
    assert [page["total"] for page in pages] == [2, 2, 2]
    assert pages[0]["items"][0]["id"] != pages[1]["items"][0]["id"]
    assert pages[2]["items"] == []
    for key in ("category", "asset", "endpoint", "source", "assessment_id"):
        response = await client.get("/api/v1/findings", params={**params, key: "absent"})
        assert response.json()["total"] == 0


@pytest.mark.asyncio
async def test_unknown_assessment_cannot_receive_finding(client: AsyncClient):
    result = await client.post("/api/v1/findings", json={"assessment_id": "missing", "title": "Test"})
    assert result.status_code == 404


def test_raw_data_excluded_from_review_json():
    from backend.api.schemas import FindingResponse

    finding = FindingResponse.model_construct(scanner_raw={"evidence": "private-value"})
    assert finding.model_dump()["scanner_raw"] is None
    assert "private-value" not in finding.model_dump_json()


@pytest.mark.asyncio
async def test_saved_inventory_review(client, db_session):
    from backend.database.models import Asset, Endpoint, Technology

    aid, _ = await _make_assessment_with_finding(client)
    other, _ = await _make_assessment_with_finding(client)
    for i in range(26):
        db_session.add(Asset(assessment_id=aid, asset_type="sample", asset_value=f"row{i}",
                             evidence="private"))
        db_session.add(Technology(assessment_id=aid, technology_name=f"sample{i}", evidence="private"))
        db_session.add(Endpoint(assessment_id=aid, url=f"https://user:private@example.invalid/{i}?key=private",
                                path=f"/{i}#private", parameters={"key": "private"}))
    await db_session.flush()
    base = f"/api/v1/assessments/{aid}"
    stats = (await client.get(base + "/recon-summary")).json()
    assert len(stats["top_technologies"]) == 10
    for tab in ["assets", "endpoints", "technologies"]:
        assert stats[tab + "_total"] == 26
        first = await client.get(f"{base}/{tab}?limit=25")
        last = await client.get(f"{base}/{tab}?skip=25&limit=25")
        assert "private" not in first.text + last.text
        assert len(first.json()) == 25 and len(last.json()) == 1
        assert last.json()[0]["id"] not in {row["id"] for row in first.json()}
        assert (await client.get(f"/api/v1/assessments/{other}/{tab}")).json() == []


@pytest.mark.asyncio
async def test_review_rationale(client):
    _, fid = await _make_assessment_with_finding(client)
    path = f"/api/v1/findings/{fid}"
    initial = (await client.get(path)).json()
    assert initial["severity_rationale"]
    assert "severity_rationale" in initial["derived_fields"]
    for value in ("Limited business impact", ""):
        response = await client.patch(path, json={"severity_rationale": value})
        assert response.status_code == 200
        saved = (await client.get(path)).json()
        assert saved["severity_rationale"] == value
        assert "severity_rationale" not in saved["derived_fields"]
    assert (await client.patch(path, json={"severity_rationale": "x" * 4001})).status_code == 422


@pytest.mark.asyncio
async def test_review_defaults_and_legacy_cookie_mask(client, db_session):
    from backend.database.models import Evidence, EvidenceType, Finding
    aid, fid = await _make_assessment_with_finding(client)
    finding = await db_session.get(Finding, fid)
    finding.title = "Cookie 'sample' missing SameSite attribute"
    finding.discovered_by = "cookie_check"
    finding.severity = "low"
    finding.root_cause = "Reviewed by analyst"
    evidence = Evidence(assessment_id=aid, finding_id=fid, evidence_type=EvidenceType.SCANNER_OUTPUT,
                        content="Evidence: Set-Cookie: demo=private-marker; PHPSESSID=private-marker")
    db_session.add(evidence)
    await db_session.flush()
    path = f"/api/v1/findings/{fid}"
    data = (await client.get(path)).json()
    assert data["affected_asset"] == "example.com"
    assert data["root_cause"] == "Reviewed by analyst"
    assert data["cvss_score"] is None
    assert "reproduction_steps" in data["derived_fields"]
    assert data["severity_rationale"]
    for url in [path + "/evidence", f"/api/v1/evidence/{evidence.id}/download"]:
        response = await client.get(url)
        assert response.status_code == 200
        assert "private-marker" not in response.text
        assert "[REDACTED]" in response.text


@pytest.mark.asyncio
async def test_existing_and_unknown_review_types(client, db_session):
    from backend.core.review_context import RULES
    from backend.database.models import Finding
    aid, fid = await _make_assessment_with_finding(client)
    record = await db_session.get(Finding, fid)
    record.cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    record.cvss_score = 0.0
    record.business_impact = "Owner assessment"
    for rule in [*RULES, "future-rule"]:
        record.scanner_raw = {"rule_id": rule, "detection_confidence": "medium",
                              "evidence": "private-marker"}
        await db_session.flush()
        response = await client.get(f"/api/v1/findings/{fid}")
        data = response.json()
        assert "private-marker" not in response.text
        assert data["business_impact"] == "Owner assessment"
        assert data["cvss_version"] == "3.1" and data["cvss_score"] == 0
        assert data["confidence"] == "medium"
        for key in ("description", "severity_rationale", "technical_impact", "root_cause",
                    "reproduction_steps", "remediation_guidance"):
            assert data[key] and key in data["derived_fields"]
        if rule in RULES:
            assert data["technical_impact"] == RULES[rule].impact
        assert record.technical_impact is None
    new = await client.post("/api/v1/findings", json={
        "assessment_id": aid, "title": "New review category", "technical_impact": "Reviewer input",
        "reproduction_steps": "Analyst notes", "vulnerability_type": "Other",
    })
    assert new.status_code == 201
    data = new.json()
    assert data["technical_impact"] == "Reviewer input"
    assert data["reproduction_steps"] == "Analyst notes"
    assert data["business_impact"] is None
    assert data["cvss_score"] is None and data["cvss_vector"] is None
    assert data["root_cause"] and data["remediation_guidance"]


@pytest.mark.asyncio
async def test_review_history_is_scoped_and_omits_free_text(client):
    aid, fid = await _make_assessment_with_finding(client)
    other, other_id = await _make_assessment_with_finding(client)
    path = f"/api/v1/findings/{fid}"
    saved = await client.patch(path, json={"remediation_status": "fixed",
                                           "validation_notes": "password=PRIVATE_MARKER"})
    assert saved.status_code == 200 and "PRIVATE_MARKER" not in saved.text
    assert saved.json()["retest_status"] == "not_retested"
    assert (await client.post(path + "/retest?retest_status=still_vulnerable")).status_code == 200
    assert (await client.post(path + "/validate?validation_status=under_investigation")).status_code == 200
    history = f"/api/v1/assessments/{aid}/activity?finding_id={fid}"
    result = await client.get(history)
    assert result.status_code == 200 and "PRIVATE_MARKER" not in result.text
    assert "open → fixed" in result.text
    assert "not_retested → still_vulnerable" in result.text
    assert "potential → under_investigation" in result.text
    assert all(item["details"]["finding_id"] == fid for item in result.json()["items"])
    assert not (await client.get(history.replace(fid, other_id))).json()["items"]
    assert not (await client.get(history.replace(aid, other))).json()["items"]
    assert (await client.delete(path)).status_code == 200
    assert "finding_deleted" in (await client.get(history)).text


def test_mapping_summary_never_invents_tool_execution():
    from backend.core.event_manager import mapping_summary
    assert mapping_summary({}) is None
    assert mapping_summary({"endpoints_discovered": None, "endpoints_persisted": 0}) is None
    summary = mapping_summary({"endpoints_discovered": 0, "endpoints_persisted": 0})
    assert "Coverage is unverified" in summary and "Katana" not in summary
    assert "returned 3 endpoints and saved 1" in mapping_summary({
        "endpoints_discovered": 3, "endpoints_persisted": 1})


@pytest.mark.asyncio
@pytest.mark.parametrize("state,exit_code,counts,expected", [
    ("completed", 0, (3, 2, 1), "completed"),
    ("completed", 0, (0, 0, 0), "completed"),
    ("skipped", None, (None, None, None), "skipped"),
    ("launch_failed", None, (None, None, None), "launch_failed"),
    ("timed_out", None, (None, None, None), "timed_out"),
    ("returned", 13, (None, None, None), "failed"),
    ("completed", 0, (4, 0, 0), "completed"),
])
async def test_operation_history(client, db_session, state, exit_code, counts, expected):
    from datetime import datetime, timedelta
    from unittest.mock import Mock

    from backend.core.orchestrator import _make_job, _operation

    aid, _ = await _make_assessment_with_finding(client)
    job = _make_job(aid, "Fixture")
    db_session.add(job)
    await db_session.flush()
    process = Mock(returncode=exit_code)
    reason = "Fixture reason api_key=hidden" if expected != "completed" else None
    _operation(job, "fixture", state, exit_code=process.returncode,
               started=datetime.now(UTC) - timedelta(seconds=1),
               parsed_count=counts[0], accepted_count=counts[1], saved_count=counts[2],
               reason=reason, error_code="secret=hidden")
    await db_session.commit()
    data = (await client.get(f"/api/v1/assessments/{aid}/activity?tool=fixture")).json()
    row, = data["items"]
    assert row["job_id"] == job.id and row["assessment_id"] == aid
    d = row["details"]
    assert d["status"] == expected and d["exit_code"] == exit_code
    assert d["operation_id"] == job.configuration_snapshot["scanner_records"][0]["operation_id"]
    assert len(d["operation_id"]) == 32
    assert d["duration_seconds"] >= 1
    assert tuple(d[k] for k in ("parsed_count", "accepted_count", "saved_count")) == counts
    assert "hidden" not in str(data)
    if reason:
        assert "Fixture reason" in row["message"] and d["error_code"].startswith("OP-")


@pytest.mark.asyncio
async def test_activity_history_multi_filter_params(client, db_session):
    from backend.core.orchestrator import _make_job
    from backend.database.models import (
        ActivityLog,
        Assessment,
        Environment,
        EventSeverity,
        ScanProfile,
    )

    assessment = Assessment(
        assessment_code="VAPT-MULTI-ACT",
        name="Multi Filter Activity",
        organization="Test Org",
        target_url="https://example.com",
        environment=Environment.STAGING,
        scan_profile=ScanProfile.STANDARD,
        authorization_confirmed=True,
    )
    db_session.add(assessment)
    await db_session.flush()
    aid = assessment.id
    job_recon = _make_job(aid, "reconnaissance")
    job_recon.tool_name = "subfinder"
    job_vuln = _make_job(aid, "vulnerability_assessment")
    job_vuln.tool_name = "nuclei"
    db_session.add_all([job_recon, job_vuln])
    await db_session.flush()

    db_session.add_all([
        ActivityLog(
            assessment_id=aid,
            job_id=job_recon.id,
            event_type="recon_subdomains",
            severity=EventSeverity.INFO,
            message="Subdomains found",
        ),
        ActivityLog(
            assessment_id=aid,
            job_id=job_vuln.id,
            event_type="mapping_warning",
            severity=EventSeverity.WARNING,
            message="Partial scan",
        ),
        ActivityLog(
            assessment_id=aid,
            job_id=job_vuln.id,
            event_type="tool_outcome",
            severity=EventSeverity.ERROR,
            message="Nuclei failed",
        ),
    ])
    await db_session.commit()

    from typing import Any, cast

    from httpx import ASGITransport, AsyncClient

    from backend.main import app

    async with AsyncClient(
        transport=ASGITransport(app=cast(Any, app), client=("127.0.0.2", 50000)),
        base_url="http://test",
    ) as isolated_client:
        resp = await isolated_client.get(
            f"/api/v1/assessments/{aid}/activity",
            params=[("severity", "info"), ("severity", "warning")],
        )
        assert resp.status_code == 200
        assert {item["event_type"] for item in resp.json()["items"]} == {"recon_subdomains", "mapping_warning"}

        resp_tools = await isolated_client.get(
            f"/api/v1/assessments/{aid}/activity",
            params=[("tool", "subfinder"), ("tool", "nuclei")],
        )
        assert resp_tools.status_code == 200
        assert len(resp_tools.json()["items"]) == 3

        resp_single = await isolated_client.get(
            f"/api/v1/assessments/{aid}/activity",
            params={"phase": "reconnaissance", "event_type": "recon_subdomains"},
        )
        assert resp_single.status_code == 200
        assert [item["event_type"] for item in resp_single.json()["items"]] == ["recon_subdomains"]

        bad = await isolated_client.get(f"/api/v1/assessments/{aid}/activity", params={"phase": ""})
        assert bad.status_code == 422
