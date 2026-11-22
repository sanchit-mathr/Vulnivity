"""Integration tests for Phase 5 API endpoints."""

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
