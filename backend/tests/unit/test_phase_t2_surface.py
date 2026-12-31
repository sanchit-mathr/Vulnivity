"""PHASE-T2 unit tests: canonical normalization, prioritization, safe HTTP, OpenAPI, and Alembic migration."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from alembic import command as alembic_command
from alembic.config import Config
from sqlalchemy import select

from backend.core.attack_surface import (
    RequestBudget,
    canonical_asset_identity,
    canonical_endpoint_url,
    select_bounded_http_assets,
)
from backend.core.endpoint_prioritizer import (
    build_parameter_metadata,
    prioritize_endpoint,
    tag_parameter_name,
)
from backend.core.result_normalizer import (
    upsert_endpoint,
    upsert_live_host,
    upsert_subdomain_candidate,
    upsert_technology,
)
from backend.core.safe_http import safe_get
from backend.core.scope_manager import ScopeManager
from backend.database.models import (
    Assessment,
    Asset,
    AssetScopeStatus,
    Environment,
    ScanProfile,
    Technology,
)
from backend.modules.mapping.endpoint_mapper import DiscoveredEndpoint, parse_openapi_spec
from backend.modules.reconnaissance.live_host_detection import LiveHostResult
from backend.modules.reconnaissance.subdomain_discovery import SubdomainCandidate
from backend.modules.reconnaissance.technology_detection import TechnologyDetection


def test_canonical_asset_and_endpoint_normalization() -> None:
    ck1, h1, p1, s1, d1 = canonical_asset_identity("http_service", "HTTPS://EXAMPLE.COM:443/app?a=1#frag")
    ck2, h2, p2, s2, d2 = canonical_asset_identity("http_service", "https://example.com/")
    assert ck1 == ck2 == "http_service:https://example.com"
    assert (h1, p1, s1, d1) == (h2, p2, s2, d2)

    ck_port, _, port_val, _, disp = canonical_asset_identity("http_service", "http://example.com:8080/x")
    assert ck_port == "http_service:http://example.com:8080"
    assert port_val == 8080 and disp == "http://example.com:8080"

    ck_v6, h_v6, _, _, _ = canonical_asset_identity("http_service", "http://[::1]:80/test")
    assert ck_v6 == "http_service:http://[::1]"
    assert h_v6 == "::1"

    u1, path1, orig1, q1 = canonical_endpoint_url("https://EXAMPLE.com:443/api/users?b=secret&a=123#top")
    u2, path2, orig2, q2 = canonical_endpoint_url("https://example.com/api/users?a=999&b=other")
    assert u1 == u2 == "https://example.com/api/users?a=&b="
    assert path1 == path2 == "/api/users"
    assert orig1 == orig2 == "https://example.com"
    assert q1 == q2 == ["a", "b"]


def test_parameter_tagging_and_endpoint_priority_worked_example() -> None:
    assert "idor_candidate" not in tag_parameter_name("valid")
    assert "idor_candidate" not in tag_parameter_name("grid")
    assert "idor_candidate" in tag_parameter_name("user_id")
    assert "auth_param" in tag_parameter_name("password")
    assert "ssrf_candidate" in tag_parameter_name("webhook_url")

    meta = build_parameter_metadata({"user_id": "super-secret-value"}, default_location="query")
    assert meta == [{"name": "user_id", "locations": ["query"], "risk_tags": ["idor_candidate"]}]
    assert "super-secret-value" not in json.dumps(meta)

    worked = prioritize_endpoint(
        method="POST",
        path="/api/v1/users/export",
        parameter_metadata=meta,
        discovery_sources=["openapi"],
        status_code=403,
        is_primary_asset=True,
    )
    assert worked.priority_score == 84
    assert worked.priority_tier == "critical"
    assert worked.endpoint_category == "file_ops"
    assert worked.is_api is True

    static = prioritize_endpoint(
        method="GET",
        path="/static/app.css",
        parameter_metadata=meta,
        discovery_sources=["html_link"],
        status_code=200,
    )
    assert static.endpoint_category == "static_asset"
    assert static.priority_score <= 15

    dead = prioritize_endpoint(
        method="GET",
        path="/old/page",
        discovery_sources=["html_link"],
        status_code=404,
    )
    assert dead.priority_score == 0
    assert any(r["factor"] == "status_not_found" and r["weight"] == -15 for r in dead.priority_reasons)


def test_select_bounded_http_assets_orders_primary_first_and_excludes_candidates() -> None:
    a_primary = Asset(asset_type="http_service", asset_value="https://app.example.com", canonical_key="http_service:https://app.example.com", scope_status="in_scope", is_primary=True, reachable=True, exposure_score=10)
    a_cand = Asset(asset_type="http_service", asset_value="https://shadow.example.com", canonical_key="http_service:https://shadow.example.com", scope_status="candidate", is_primary=False, reachable=True, exposure_score=99)
    a_hi = Asset(asset_type="http_service", asset_value="https://admin.example.com", canonical_key="http_service:https://admin.example.com", scope_status="promoted", is_primary=False, reachable=True, exposure_score=75)
    a_mid = Asset(asset_type="http_service", asset_value="https://api.example.com", canonical_key="http_service:https://api.example.com", scope_status="in_scope", is_primary=False, reachable=True, exposure_score=50)
    a_low = Asset(asset_type="http_service", asset_value="https://blog.example.com", canonical_key="http_service:https://blog.example.com", scope_status="in_scope", is_primary=False, reachable=True, exposure_score=20)

    planned, skipped = select_bounded_http_assets([a_low, a_cand, a_mid, a_hi, a_primary], max_secondary=2)
    assert [a.asset_value for a in planned] == [
        "https://app.example.com",
        "https://admin.example.com",
        "https://api.example.com",
    ]
    assert [a.asset_value for a in skipped] == ["https://blog.example.com"]


def test_parse_openapi_spec_bounds_and_security() -> None:
    scope = ScopeManager([{"scope_type": "hostname", "scope_value": "api.example.com", "is_allowed": True}])
    spec = {
        "openapi": "3.0.3",
        "paths": {
            "/users/{id}": {
                "get": {
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {"name": "filter", "in": "query", "example": "do-not-store"},
                        {"$ref": "https://evil.example.com/ext.json"},
                    ],
                },
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "properties": {
                                        "email": {"type": "string", "example": "secret@example.com"},
                                        "role": {"type": "string"},
                                    }
                                }
                            }
                        }
                    }
                },
            }
        },
    }
    eps = parse_openapi_spec(
        json.dumps(spec),
        base_url="https://api.example.com",
        spec_url="https://api.example.com/openapi.json",
        scope_manager=scope,
        content_type="application/json",
    )
    assert len(eps) == 2
    get_ep = next(e for e in eps if e.method == "GET")
    assert get_ep.authentication_required is True
    assert get_ep.auth_inference_source == "openapi_security"
    assert "do-not-store" not in json.dumps(get_ep.parameter_metadata)
    assert {m["name"] for m in get_ep.parameter_metadata} == {"id", "filter"}

    post_ep = next(e for e in eps if e.method == "POST")
    assert {m["name"] for m in post_ep.parameter_metadata} == {"id", "email", "role"}
    assert "secret@example.com" not in json.dumps(post_ep.parameter_metadata)

    # Oversized OpenAPI spec rejected
    huge = json.dumps({"openapi": "3.0.0", "paths": {}, "pad": "x" * 600_000})
    assert parse_openapi_spec(huge, base_url="https://api.example.com", spec_url="https://api.example.com/openapi.json", scope_manager=scope) == []


@pytest.mark.asyncio
async def test_safe_get_blocks_cross_scope_and_metadata_redirects(public_dns) -> None:
    scope = ScopeManager([{"scope_type": "hostname", "scope_value": "app.example.com", "is_allowed": True}])

    for target_loc in ("https://evil.example.org/steal", "http://169.254.169.254/latest/meta-data", "file:///etc/passwd"):
        client = MagicMock()
        client.get = AsyncMock(
            return_value=httpx.Response(302, headers={"Location": target_loc}, request=httpx.Request("GET", "https://app.example.com/"))
        )
        resp, chain, err = await safe_get(
            "https://app.example.com/",
            scope_manager=scope,
            client=client,
            request_budget=RequestBudget(limit=10),
        )
        assert err is not None and "redirect blocked" in err.lower()
        assert client.get.await_count == 1
        assert chain == [target_loc]


@pytest.mark.asyncio
async def test_upsert_preserves_multi_asset_tech_and_protected_scope(db_session) -> None:
    assessment = Assessment(
        assessment_code="VAPT-T2-UPSERT",
        name="Upsert Test",
        organization="Test Org",
        target_url="https://app.example.com",
        environment=Environment.STAGING,
        scan_profile=ScanProfile.STANDARD,
        authorization_confirmed=True,
    )
    db_session.add(assessment)
    await db_session.flush()

    scope = ScopeManager([{"scope_type": "domain", "scope_value": "example.com", "is_allowed": True}])
    primary, c1 = await upsert_live_host(
        db_session, assessment.id, LiveHostResult(url="https://app.example.com/", reachable=True, status_code=200), scope_manager=scope, is_primary=True
    )
    assert primary is not None and c1 is True
    # Duplicate with default port enriches rather than creates a duplicate row
    primary_dup, c2 = await upsert_live_host(
        db_session, assessment.id, LiveHostResult(url="https://APP.example.com:443", reachable=True, status_code=200, discovery_source="httpx_fallback"), scope_manager=scope
    )
    assert primary_dup is not None and primary_dup.id == primary.id and c2 is False
    assert "httpx_fallback" in (primary_dup.discovery_sources or [])

    secondary, _ = await upsert_live_host(
        db_session, assessment.id, LiveHostResult(url="https://api.example.com", reachable=True, status_code=200), scope_manager=scope
    )
    assert secondary is not None and secondary.id != primary.id

    # Same technology name with different versions on two assets BOTH survive
    t1, _ = await upsert_technology(db_session, assessment.id, TechnologyDetection(name="nginx", category="Web Server", version="1.24", confidence="medium", evidence="Server: nginx/1.24", detection_source="response_header"), asset_id=primary.id)
    t2, _ = await upsert_technology(db_session, assessment.id, TechnologyDetection(name="nginx", category="Web Server", version="1.18", confidence="high", evidence="Server: nginx/1.18", detection_source="httpx_tool"), asset_id=secondary.id)
    assert t1.id != t2.id
    assert t1.version == "1.24" and t2.version == "1.18"
    assert t1.category == "Web Server"

    # Protected scope status is never downgraded by re-discovery
    sub, _ = await upsert_subdomain_candidate(db_session, assessment.id, SubdomainCandidate(hostname="api.example.com", in_scope=True), scope_manager=scope)
    sub.scope_status = AssetScopeStatus.PROMOTED.value
    await db_session.flush()
    sub_again, _ = await upsert_subdomain_candidate(db_session, assessment.id, SubdomainCandidate(hostname="api.example.com", in_scope=False), scope_manager=scope)
    assert sub_again.scope_status == AssetScopeStatus.PROMOTED.value

    # Endpoint merge + endpoint_technologies link (e.g., GraphQL)
    ep1, created1 = await upsert_endpoint(
        db_session, assessment.id,
        DiscoveredEndpoint(url="https://api.example.com/graphql?b=1&a=2", path="/graphql", method="POST", status_code=None, content_type="application/json", parameters={"b": "secret"}, discovery_source="html_form", is_form=True),
        asset_id=secondary.id,
    )
    ep2, created2 = await upsert_endpoint(
        db_session, assessment.id,
        DiscoveredEndpoint(url="https://api.example.com/graphql?a=9&b=8", path="/graphql", method="POST", status_code=403, content_type="application/graphql", parameters={"a": "hidden"}, discovery_source="openapi", is_api=True),
        asset_id=secondary.id,
    )
    assert created1 is True and created2 is False and ep1.id == ep2.id
    assert set(ep2.discovery_sources or []) == {"html_form", "openapi"}
    assert ep2.authentication_required is True and ep2.auth_inference_source == "status_403"
    techs = (await db_session.execute(select(Technology).where(Technology.assessment_id == assessment.id, Technology.asset_id == secondary.id))).scalars().all()
    assert any(t.technology_name == "GraphQL" for t in techs)


def test_alembic_t2_migration_backfill_and_downgrade(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "legacy_t2.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("DATABASE_URL", db_url)

    alembic_ini = Path(__file__).resolve().parents[3] / "alembic.ini"
    cfg = Config(str(alembic_ini))

    # Build legacy DB at PHASE-T1 head
    alembic_command.upgrade(cfg, "c3e402ab172d")

    now = datetime.now(UTC).isoformat()
    conn = sqlite3.connect(str(db_file))
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO assessments (id, assessment_code, name, organization, target_url, environment, status, scan_profile, authorization_confirmed, created_at, updated_at) "
        "VALUES ('a1', 'VAPT-LEG-1', 'Legacy', 'Org', 'https://app.example.com/', 'staging', 'completed', 'standard', 1, ?, ?)",
        (now, now),
    )
    cur.execute("INSERT INTO scope_entries (id, assessment_id, scope_type, scope_value, is_allowed, created_at) VALUES ('s1', 'a1', 'hostname', 'app.example.com', 1, ?)", (now,))
    # Duplicate http_service URLs + candidate subdomain
    cur.execute("INSERT INTO assets (id, assessment_id, asset_type, asset_value, discovery_source, discovered_at) VALUES ('as1', 'a1', 'http_service', 'https://app.example.com', 'httpx', ?)", (now,))
    cur.execute("INSERT INTO assets (id, assessment_id, asset_type, asset_value, discovery_source, discovered_at) VALUES ('as2', 'a1', 'http_service', 'https://app.example.com/', 'httpx_fallback', ?)", (now,))
    cur.execute("INSERT INTO assets (id, assessment_id, asset_type, asset_value, discovery_source, discovered_at) VALUES ('as3', 'a1', 'subdomain', 'shadow.example.com', 'subfinder', ?)", (now,))
    # Orphaned endpoint + linked-by-origin endpoint + duplicate-pointed endpoint
    cur.execute("INSERT INTO endpoints (id, assessment_id, asset_id, url, path, http_method, parameters, discovery_source, status_code, discovered_at) VALUES ('e1', 'a1', 'missing-asset', 'https://app.example.com/admin?token=abc', '/admin', 'POST', '{\"token\": \"abc\"}', 'html_form', 403, ?)", (now,))
    cur.execute("INSERT INTO endpoints (id, assessment_id, asset_id, url, path, http_method, discovery_source, discovered_at) VALUES ('e2', 'a1', 'as2', 'https://app.example.com/static/a.css', '/static/a.css', 'GET', 'html_link', ?)", (now,))
    # Single-asset technology (should backfill to surviving primary asset as1)
    cur.execute("INSERT INTO technologies (id, assessment_id, asset_id, technology_name, detection_source, detected_at) VALUES ('t1', 'a1', NULL, 'nginx', 'response_header', ?)", (now,))
    conn.commit()
    conn.close()

    # Upgrade to T2 head
    alembic_command.upgrade(cfg, "head")

    conn = sqlite3.connect(str(db_file))
    cur = conn.cursor()
    cur.execute("SELECT id, scope_status, is_primary, canonical_key FROM assets ORDER BY id")
    asset_rows = cur.fetchall()
    assert len(asset_rows) == 2  # as2 merged into as1!
    assert asset_rows[0] == ("as1", "in_scope", 1, "http_service:https://app.example.com")
    assert asset_rows[1] == ("as3", "candidate", 0, "subdomain:shadow.example.com")

    cur.execute("SELECT id, asset_id, priority_tier, endpoint_category FROM endpoints ORDER BY id")
    ep_rows = cur.fetchall()
    assert ep_rows[0][1] == "as1" and ep_rows[0][2] in ("high", "critical") and ep_rows[0][3] == "admin"
    assert ep_rows[1][1] == "as1" and ep_rows[1][3] == "static_asset"

    cur.execute("SELECT asset_id, normalized_name FROM technologies WHERE id = 't1'")
    assert cur.fetchone() == ("as1", "nginx")
    conn.close()

    # Verify clean downgrade and re-upgrade
    alembic_command.downgrade(cfg, "c3e402ab172d")
    alembic_command.upgrade(cfg, "head")


@pytest.mark.asyncio
async def test_sqlite_pragma_foreign_keys_enabled() -> None:
    from sqlalchemy import text

    from backend.database.database import engine

    if engine.dialect.name != "sqlite":
        pytest.skip("SQLite only")
    async with engine.connect() as conn:
        fk = (await conn.execute(text("PRAGMA foreign_keys"))).scalar_one()
        assert fk == 1
