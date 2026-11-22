"""Integration tests for Phase 3 reconnaissance API endpoints."""

import pytest
from httpx import AsyncClient


async def _make_assessment(client: AsyncClient) -> str:
    resp = await client.post("/api/v1/assessments", json={
        "name": "Recon Test",
        "organization": "Test Org",
        "target_url": "https://example.com",
        "environment": "staging",
        "scan_profile": "passive",
        "authorization_confirmed": True,
    })
    assert resp.status_code == 201
    return resp.json()["id"]


@pytest.mark.asyncio
async def test_assets_endpoint_empty(client: AsyncClient):
    aid = await _make_assessment(client)
    resp = await client.get(f"/api/v1/assessments/{aid}/assets")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_endpoints_endpoint_empty(client: AsyncClient):
    aid = await _make_assessment(client)
    resp = await client.get(f"/api/v1/assessments/{aid}/endpoints")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_technologies_endpoint_empty(client: AsyncClient):
    aid = await _make_assessment(client)
    resp = await client.get(f"/api/v1/assessments/{aid}/technologies")
    assert resp.status_code == 200
    assert resp.json() == []


@pytest.mark.asyncio
async def test_recon_summary_empty(client: AsyncClient):
    aid = await _make_assessment(client)
    resp = await client.get(f"/api/v1/assessments/{aid}/recon-summary")
    assert resp.status_code == 200
    data = resp.json()
    assert data["assets_total"] == 0
    assert data["endpoints_total"] == 0
    assert data["technologies_total"] == 0
    assert isinstance(data["asset_types"], dict)
    assert isinstance(data["top_technologies"], list)


@pytest.mark.asyncio
async def test_assets_404_for_missing_assessment(client: AsyncClient):
    resp = await client.get("/api/v1/assessments/nonexistent/assets")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_technologies_404_for_missing_assessment(client: AsyncClient):
    resp = await client.get("/api/v1/assessments/nonexistent/technologies")
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_endpoints_filter_by_method(client: AsyncClient):
    aid = await _make_assessment(client)
    # Filter on method — no data yet, but should return 200 not 422
    resp = await client.get(f"/api/v1/assessments/{aid}/endpoints?method=GET")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)
