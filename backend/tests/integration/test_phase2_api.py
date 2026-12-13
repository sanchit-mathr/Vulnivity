"""Integration tests for Phase 2 API endpoints."""

import pytest
from httpx import AsyncClient


# ---------------------------------------------------------------------------
# Scope routes
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_add_scope_entry(client: AsyncClient):
    # Create an assessment first
    create_resp = await client.post("/api/v1/assessments", json={
        "name": "Scope Test",
        "organization": "Test Org",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    })
    assert create_resp.status_code == 201
    assessment_id = create_resp.json()["id"]

    # Add a scope entry
    scope_resp = await client.post(f"/api/v1/assessments/{assessment_id}/scope", json={
        "scope_type": "domain",
        "scope_value": "api.example.com",
        "is_allowed": True,
        "description": "API subdomain",
    })
    assert scope_resp.status_code == 201
    data = scope_resp.json()
    assert data["scope_value"] == "api.example.com"
    assert data["scope_type"] == "domain"
    return assessment_id


@pytest.mark.asyncio
async def test_list_scope_entries(client: AsyncClient):
    create_resp = await client.post("/api/v1/assessments", json={
        "name": "Scope List Test",
        "organization": "Test Org",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    })
    assessment_id = create_resp.json()["id"]

    list_resp = await client.get(f"/api/v1/assessments/{assessment_id}/scope")
    assert list_resp.status_code == 200
    entries = list_resp.json()
    assert isinstance(entries, list)
    # Should have at least the auto-added entry from assessment creation
    assert len(entries) >= 1


@pytest.mark.asyncio
async def test_delete_scope_entry(client: AsyncClient):
    create_resp = await client.post("/api/v1/assessments", json={
        "name": "Scope Delete Test",
        "organization": "Test Org",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    })
    assessment_id = create_resp.json()["id"]

    # Add then delete
    add_resp = await client.post(f"/api/v1/assessments/{assessment_id}/scope", json={
        "scope_type": "hostname",
        "scope_value": "staging.example.com",
        "is_allowed": True,
    })
    scope_id = add_resp.json()["id"]

    del_resp = await client.delete(f"/api/v1/assessments/{assessment_id}/scope/{scope_id}")
    assert del_resp.status_code == 204


@pytest.mark.asyncio
async def test_scope_validate_endpoint_in_scope(client: AsyncClient, public_dns):
    create_resp = await client.post("/api/v1/assessments", json={
        "name": "Validate In Scope",
        "organization": "Test Org",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    })
    assessment_id = create_resp.json()["id"]

    resp = await client.post(
        f"/api/v1/assessments/{assessment_id}/scope/validate",
        json={"url": "https://example.com/login"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["valid"] is True
    assert data["in_scope"] is True
    assert data["hostname"] == "example.com"


@pytest.mark.asyncio
async def test_scope_validate_endpoint_out_of_scope(client: AsyncClient, public_dns):
    create_resp = await client.post("/api/v1/assessments", json={
        "name": "Validate Out Of Scope",
        "organization": "Test Org",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    })
    assessment_id = create_resp.json()["id"]

    resp = await client.post(
        f"/api/v1/assessments/{assessment_id}/scope/validate",
        json={"url": "https://evil.com/attack"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["in_scope"] is False
    assert len(data["errors"]) > 0


@pytest.mark.asyncio
async def test_scope_validate_bad_scheme(client: AsyncClient):
    create_resp = await client.post("/api/v1/assessments", json={
        "name": "Validate Bad Scheme",
        "organization": "Test Org",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    })
    assessment_id = create_resp.json()["id"]

    resp = await client.post(
        f"/api/v1/assessments/{assessment_id}/scope/validate",
        json={"url": "ftp://example.com/file"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["valid"] is False


@pytest.mark.asyncio
async def test_scope_validate_metadata_blocked(client: AsyncClient):
    create_resp = await client.post("/api/v1/assessments", json={
        "name": "Metadata Block Test",
        "organization": "Test Org",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    })
    assessment_id = create_resp.json()["id"]

    resp = await client.post(
        f"/api/v1/assessments/{assessment_id}/scope/validate",
        json={"url": "http://169.254.169.254/latest/meta-data/"},
    )
    assert resp.status_code == 200
    assert resp.json()["valid"] is False


# ---------------------------------------------------------------------------
# Progress endpoint
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_progress_endpoint(client: AsyncClient):
    create_resp = await client.post("/api/v1/assessments", json={
        "name": "Progress Test",
        "organization": "Test Org",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    })
    assessment_id = create_resp.json()["id"]

    resp = await client.get(f"/api/v1/assessments/{assessment_id}/progress")
    assert resp.status_code == 200
    data = resp.json()
    assert data["assessment_id"] == assessment_id
    assert "status" in data
    assert "jobs" in data
    assert "job_details" in data
    assert "recent_logs" in data
    assert "phase_labels" in data
