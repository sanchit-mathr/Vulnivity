"""Integration tests for the assessments API."""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_health_check(client: AsyncClient):
    response = await client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["database"] == "ok"


@pytest.mark.asyncio
async def test_list_assessments_empty(client: AsyncClient):
    response = await client.get("/api/v1/assessments")
    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert "total" in data


@pytest.mark.asyncio
async def test_create_assessment(client: AsyncClient):
    payload = {
        "name": "Test Assessment",
        "organization": "Test Org",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    }
    response = await client.post("/api/v1/assessments", json=payload)
    assert response.status_code == 201
    data = response.json()
    assert data["name"] == "Test Assessment"
    assert data["status"] == "pending"
    assert data["assessment_code"].startswith("VAPT-")
    # Target domain auto-added to scope
    assert len(data["scope_entries"]) >= 1


@pytest.mark.asyncio
async def test_create_assessment_invalid_url(client: AsyncClient):
    payload = {
        "name": "Bad URL Test",
        "organization": "Test Org",
        "target_url": "not-a-url",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    }
    response = await client.post("/api/v1/assessments", json=payload)
    assert response.status_code == 422  # Validation error


@pytest.mark.asyncio
async def test_get_assessment_not_found(client: AsyncClient):
    response = await client.get("/api/v1/assessments/nonexistent-id")
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_scan_blocked_without_authorization(client: AsyncClient):
    # Create assessment without authorization
    payload = {
        "name": "Unauthorized Test",
        "organization": "Test Org",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": False,
    }
    create_response = await client.post("/api/v1/assessments", json=payload)
    assert create_response.status_code == 201
    assessment_id = create_response.json()["id"]

    # Attempting to start scan should be blocked
    scan_response = await client.post(f"/api/v1/assessments/{assessment_id}/scans")
    assert scan_response.status_code == 403


@pytest.mark.asyncio
async def test_assessment_stats(client: AsyncClient):
    response = await client.get("/api/v1/assessments/stats")
    assert response.status_code == 200
    data = response.json()
    assert "total" in data
    assert "running" in data
    assert "completed" in data


@pytest.mark.asyncio
async def test_assessment_lifecycle(client: AsyncClient):
    created = await client.post("/api/v1/assessments", json={
        "name": "Lifecycle",
        "organization": "Test Org",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": False,
    })
    assert created.status_code == 201
    path = f"/api/v1/assessments/{created.json()['id']}"
    updated = await client.patch(path, json={"name": "Renamed"})
    assert updated.status_code == 200
    fetched = await client.get(path)
    assert fetched.status_code == 200
    assert fetched.json()["name"] == "Renamed"
    assert fetched.json()["assessment_code"] == created.json()["assessment_code"]
    assert (await client.delete(path)).status_code == 200
    assert (await client.get(path)).status_code == 404
