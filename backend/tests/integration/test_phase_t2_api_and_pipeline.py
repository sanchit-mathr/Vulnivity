"""PHASE-T2 integration tests: promotion API, follow-up assessment, attack-surface graph, and multi-asset pipeline."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from backend.core.orchestrator import AssessmentOrchestrator
from backend.database.models import (
    ActivityLog,
    Assessment,
    AssessmentStatus,
    Asset,
    AssetScanStatus,
    AssetScopeStatus,
    Endpoint,
    Environment,
    Finding,
    ScanJob,
    ScanProfile,
    ScopeEntry,
    Technology,
)
from backend.integrations.base_adapter import ExecutionResult, ToolAvailability
from backend.modules.cve_intelligence.cve_assessment import CVEAssessmentResult
from backend.modules.cve_intelligence.version_matcher import CVEMatch
from backend.modules.mapping.endpoint_mapper import DiscoveredEndpoint
from backend.modules.reconnaissance.dns_discovery import DNSRecordResult
from backend.modules.reconnaissance.live_host_detection import LiveHostResult
from backend.modules.reconnaissance.subdomain_discovery import SubdomainCandidate


async def _create_completed_assessment(db_session, public_dns=None) -> tuple[Assessment, Asset, Asset, Asset]:
    a = Assessment(
        assessment_code="VAPT-T2-API",
        name="Surface API Test",
        organization="Lab Org",
        target_url="https://app.example.com",
        environment=Environment.STAGING,
        status=AssessmentStatus.COMPLETED,
        scan_profile=ScanProfile.STANDARD,
        authorization_confirmed=True,
        scope_snapshot=[{"scope_type": "hostname", "scope_value": "app.example.com", "is_allowed": True}],
    )
    db_session.add(a)
    await db_session.flush()

    db_session.add(
        ScopeEntry(assessment_id=a.id, scope_type="hostname", scope_value="app.example.com", is_allowed=True)
    )
    db_session.add(
        ScopeEntry(assessment_id=a.id, scope_type="exclusion", scope_value="blocked.example.com", is_allowed=False)
    )

    primary = Asset(
        assessment_id=a.id,
        asset_type="http_service",
        asset_value="https://app.example.com",
        canonical_key="http_service:https://app.example.com",
        host="app.example.com",
        port=443,
        scheme="https",
        scope_status=AssetScopeStatus.IN_SCOPE.value,
        is_primary=True,
        reachable=True,
        exposure_score=35,
        scan_status=AssetScanStatus.SCANNED.value,
    )
    cand = Asset(
        assessment_id=a.id,
        asset_type="subdomain",
        asset_value="api.example.com",
        canonical_key="subdomain:api.example.com",
        host="api.example.com",
        scope_status=AssetScopeStatus.CANDIDATE.value,
        exposure_score=20,
        scan_status=AssetScanStatus.SKIPPED_SCOPE.value,
    )
    excl = Asset(
        assessment_id=a.id,
        asset_type="subdomain",
        asset_value="blocked.example.com",
        canonical_key="subdomain:blocked.example.com",
        host="blocked.example.com",
        scope_status=AssetScopeStatus.EXCLUDED.value,
        exposure_score=0,
        scan_status=AssetScanStatus.SKIPPED_SCOPE.value,
    )
    db_session.add_all([primary, cand, excl])
    await db_session.flush()
    cand.parent_asset_id = primary.id

    db_session.add(
        Endpoint(
            assessment_id=a.id,
            asset_id=primary.id,
            url="https://app.example.com/admin?token=supersecret",
            canonical_url="https://app.example.com/admin?token=",
            path="/admin",
            http_method="POST",
            parameters={"token": "supersecret"},
            parameter_metadata=[{"name": "token", "locations": ["form"], "risk_tags": ["auth_param"]}],
            endpoint_category="admin",
            priority_score=75,
            priority_tier="high",
            priority_reasons=[{"factor": "category_admin", "weight": 30, "reason": "Admin path"}],
            is_form=True,
            has_params=True,
            discovery_source="html_form",
            discovery_sources=["html_form"],
        )
    )
    db_session.add(
        Endpoint(
            assessment_id=a.id,
            asset_id=primary.id,
            url="https://app.example.com/style.css",
            canonical_url="https://app.example.com/style.css",
            path="/style.css",
            http_method="GET",
            endpoint_category="static_asset",
            priority_score=5,
            priority_tier="low",
            priority_reasons=[],
            discovery_source="html_link",
            discovery_sources=["html_link"],
        )
    )
    await db_session.flush()
    return a, primary, cand, excl


@pytest.mark.asyncio
async def test_candidate_promotion_guards_and_follow_up(client: AsyncClient, db_session, public_dns) -> None:
    a, primary, cand, excl = await _create_completed_assessment(db_session)
    original_snapshot = list(a.scope_snapshot or [])

    # Unconfirmed promotion rejected
    r_unconf = await client.post(
        f"/api/v1/assessments/{a.id}/assets/{cand.id}/promote",
        json={"confirm_authorization": False},
    )
    assert r_unconf.status_code == 422

    # Mismatched scope_value rejected
    r_mismatch = await client.post(
        f"/api/v1/assessments/{a.id}/assets/{cand.id}/promote",
        json={"confirm_authorization": True, "scope_type": "hostname", "scope_value": "other.example.org"},
    )
    assert r_mismatch.status_code == 422

    # Explicit exclusion blocked
    r_excl = await client.post(
        f"/api/v1/assessments/{a.id}/assets/{excl.id}/promote",
        json={"confirm_authorization": True, "scope_type": "hostname"},
    )
    assert r_excl.status_code == 409

    # Rejecting primary target blocked
    r_rej_primary = await client.post(
        f"/api/v1/assessments/{a.id}/assets/{primary.id}/reject",
        json={"create_exclusion": False},
    )
    assert r_rej_primary.status_code == 422

    # Running assessment now allows explicitly authorized mid-scan promotion while keeping scope_snapshot immutable
    a.status = AssessmentStatus.RUNNING
    await db_session.flush()
    mid_cand = Asset(
        assessment_id=a.id,
        asset_type="subdomain",
        asset_value="midscan.example.com",
        canonical_key="subdomain:midscan.example.com",
        host="midscan.example.com",
        scope_status=AssetScopeStatus.CANDIDATE.value,
        exposure_score=20,
        scan_status=AssetScanStatus.SKIPPED_SCOPE.value,
    )
    db_session.add(mid_cand)
    await db_session.flush()
    r_run = await client.post(
        f"/api/v1/assessments/{a.id}/assets/promote-bulk",
        json={"asset_ids": [mid_cand.id], "confirm_authorization": True, "notes": "Mid-scan RoE approval"},
    )
    assert r_run.status_code == 200, r_run.text
    run_body = r_run.json()
    assert run_body["promoted_count"] == 1
    assert run_body["results"][0]["asset"]["scope_status"] == "promoted"
    assert run_body["results"][0]["asset"]["scan_status"] == "not_scanned"
    assert "running" in run_body["results"][0]["note"].lower()
    assert a.scope_snapshot == original_snapshot
    a.status = AssessmentStatus.COMPLETED
    await db_session.flush()

    # Successful promotion creates ScopeEntry, logs audit, keeps historical scope_snapshot immutable
    r_ok = await client.post(
        f"/api/v1/assessments/{a.id}/assets/{cand.id}/promote",
        json={"confirm_authorization": True, "scope_type": "hostname", "notes": "Approved addendum"},
    )
    assert r_ok.status_code == 200, r_ok.text
    body = r_ok.json()
    assert body["asset"]["scope_status"] == "promoted"
    assert body["scope_type"] == "hostname"
    assert body["scope_value"] == "api.example.com"
    assert a.scope_snapshot == original_snapshot

    logs = (await db_session.execute(select(ActivityLog).where(ActivityLog.assessment_id == a.id, ActivityLog.event_type == "asset_scope_promoted"))).scalars().all()
    assert len(logs) == 2
    assert any("(mid-scan)" in log.message for log in logs)

    # Follow-up assessment copies promoted scope and resets authorization_confirmed=False
    r_fu = await client.post(f"/api/v1/assessments/{a.id}/follow-up")
    assert r_fu.status_code == 201, r_fu.text
    fu = r_fu.json()
    assert fu["status"] == "pending"
    assert fu["authorization_confirmed"] is False
    assert any(e["scope_value"] == "api.example.com" and e["is_allowed"] for e in fu["scope_entries"])


@pytest.mark.asyncio
async def test_attack_surface_endpoints_privacy_and_sorting(client: AsyncClient, db_session, public_dns) -> None:
    a, primary, _cand, _excl = await _create_completed_assessment(db_session)

    # Default endpoint sort is priority_desc, secret query values hidden
    eps = (await client.get(f"/api/v1/assessments/{a.id}/endpoints")).json()
    assert len(eps) == 2
    assert eps[0]["path"] == "/admin"
    assert eps[0]["priority_score"] == 75
    assert eps[0]["asset_id"] == primary.id
    assert "supersecret" not in str(eps)

    # Surface graph payload & summary metrics
    surf = (await client.get(f"/api/v1/assessments/{a.id}/attack-surface")).json()
    assert surf["truncated"] is False
    assert surf["summary"]["candidates_pending_review"] == 1
    assert surf["summary"]["orphaned_endpoints"] == 0
    assert any(n["node_type"] == "endpoint_cluster" for n in surf["nodes"])

    # Asset detail & reprioritize
    detail = (await client.get(f"/api/v1/assessments/{a.id}/assets/{primary.id}")).json()
    assert detail["asset"]["endpoint_count"] == 2
    assert len(detail["top_endpoints"]) == 2

    reprio = (await client.post(f"/api/v1/assessments/{a.id}/endpoints/reprioritize")).json()
    assert reprio["endpoints_reprioritized"] == 2


@pytest.mark.asyncio
async def test_bounded_multi_asset_orchestrator_phases_2_to_7(db_session, public_dns, monkeypatch) -> None:
    monkeypatch.setattr(db_session, "commit", db_session.flush)
    assessment = Assessment(
        assessment_code="VAPT-T2-MULTI",
        name="Multi Asset Pipeline",
        organization="Lab Org",
        target_url="https://app.example.com",
        environment=Environment.STAGING,
        scan_profile=ScanProfile.PASSIVE,  # max_secondary_assets = 3
        authorization_confirmed=True,
    )
    db_session.add(assessment)
    await db_session.flush()
    # Explicitly authorize *.example.com, except shadow.other.org stays candidate
    scope_snapshot = [
        {"scope_type": "domain", "scope_value": "example.com", "is_allowed": True},
    ]

    orch = AssessmentOrchestrator(assessment.id, MagicMock())
    events = MagicMock()
    events.log = AsyncMock()
    events.gaps = []

    sub_candidates = [
        SubdomainCandidate(hostname="api.example.com", in_scope=True, sources=["crtsh"]),
        SubdomainCandidate(hostname="admin.example.com", in_scope=True, sources=["crtsh"]),
        SubdomainCandidate(hostname="portal.example.com", in_scope=True, sources=["crtsh"]),
        SubdomainCandidate(hostname="extra.example.com", in_scope=True, sources=["crtsh"]),
        SubdomainCandidate(hostname="shadow.other.org", in_scope=False, sources=["crtsh"]),
    ]

    async def fake_probe(url: str, timeout: int = 10, assessment_id=None):
        return LiveHostResult(
            url=url,
            reachable=True,
            status_code=200,
            title="Lab",
            response_headers={"Server": "nginx/1.24" if "app." in url else "nginx/1.18"},
            discovery_source="httpx",
        )

    async def fake_probe_hosts(urls, timeout=10, concurrency=5, assessment_id=None):
        return [await fake_probe(u, timeout, assessment_id) for u in urls]

    mapped_urls: list[str] = []

    async def fake_map(url, scope_mgr, **kwargs):
        mapped_urls.append(url)
        return [
            DiscoveredEndpoint(
                url=f"{url.rstrip('/')}/login",
                path="/login",
                method="POST",
                status_code=200,
                content_type="text/html",
                parameters={"username": ""},
                discovery_source="html_form",
                is_form=True,
            )
        ], None

    unavailable = ToolAvailability(available=False, error="not installed")
    nuclei_avail = ToolAvailability(available=True, executable_path="nuclei", version="v3.0")
    empty_res = ExecutionResult(True, 0, "", "", 0.1, tool_name="nuclei", tool_version="v3.0")

    job2 = ScanJob(assessment_id=assessment.id, module_name="reconnaissance")
    job3 = ScanJob(assessment_id=assessment.id, module_name="technology_detection")
    job4 = ScanJob(assessment_id=assessment.id, module_name="endpoint_mapping")
    job5 = ScanJob(assessment_id=assessment.id, module_name="configuration_assessment")
    job6 = ScanJob(assessment_id=assessment.id, module_name="vulnerability_assessment")
    job7 = ScanJob(assessment_id=assessment.id, module_name="result_normalization")
    db_session.add_all([job2, job3, job4, job5, job6, job7])
    await db_session.flush()

    with (
        patch("backend.modules.reconnaissance.subdomain_discovery.discover_subdomains", new_callable=AsyncMock, return_value=(sub_candidates, None)),
        patch("backend.modules.reconnaissance.dns_discovery.resolve_hostnames", new_callable=AsyncMock, return_value=[
            DNSRecordResult(hostname="app.example.com", resolved=True, ipv4=["93.184.216.34"], canonical_name="app.edge.example.com"),
            DNSRecordResult(hostname="api.example.com", resolved=True, ipv4=["93.184.216.35"]),
        ]),
        patch("backend.modules.reconnaissance.live_host_detection.probe_host", side_effect=fake_probe),
        patch("backend.modules.reconnaissance.live_host_detection.probe_hosts", side_effect=fake_probe_hosts),
        patch("backend.core.safe_http.safe_get", new_callable=AsyncMock, return_value=(None, [], "mocked")),
        patch("backend.modules.mapping.endpoint_mapper.map_endpoints", side_effect=fake_map),
        patch("backend.modules.vulnerability_assessment.information_disclosure.check_information_disclosure", new_callable=AsyncMock, return_value=[]),
        patch("backend.integrations.zap_adapter.ZapAdapter.check_availability", return_value=unavailable),
        patch("backend.integrations.nuclei_adapter.NucleiAdapter.check_availability", return_value=nuclei_avail),
        patch("backend.integrations.nuclei_adapter.NucleiAdapter.scan_with_result", new_callable=AsyncMock, return_value=([], empty_res)) as nuclei_mock,
        patch("backend.integrations.testssl_adapter.TestSSLAdapter.check_availability", return_value=unavailable),
        patch("backend.modules.vulnerability_assessment.tls_assessment.check_tls_configuration", new_callable=AsyncMock, return_value=([], {})),
    ):
        await orch._phase_reconnaissance(db_session, job2, assessment, scope_snapshot, events)
        await orch._phase_technology_detection(db_session, job3, assessment, scope_snapshot, events)
        await orch._phase_endpoint_mapping(db_session, job4, assessment, scope_snapshot, events)
        await orch._phase_configuration_assessment(db_session, job5, assessment, scope_snapshot, events)
        await orch._phase_vulnerability_assessment(db_session, job6, assessment, scope_snapshot, events)
        await orch._phase_result_normalization(db_session, job7, assessment, scope_snapshot, events)

    # Primary + 3 secondary assets = 4 mapped; 4th secondary skipped_cap; shadow.other.org never probed/mapped!
    assert mapped_urls[0] == "https://app.example.com"
    assert len(mapped_urls) == 4
    assert all("shadow.other.org" not in u for u in mapped_urls)
    assert nuclei_mock.await_count == 4

    # Verify DNS persisted, skipped_cap recorded, zero orphaned endpoints & techs
    assets = (await db_session.execute(select(Asset).where(Asset.assessment_id == assessment.id))).scalars().all()
    primary_row = next(a for a in assets if a.is_primary)
    assert primary_row.resolved_ips == ["93.184.216.34"]
    assert primary_row.canonical_name == "app.edge.example.com"
    shadow_row = next(a for a in assets if a.asset_value == "shadow.other.org")
    assert shadow_row.scope_status == AssetScopeStatus.CANDIDATE.value
    assert shadow_row.scan_status == AssetScanStatus.SKIPPED_SCOPE.value
    skipped_cap = [a for a in assets if a.asset_type == "http_service" and a.scan_status == AssetScanStatus.SKIPPED_CAP.value]
    assert len(skipped_cap) == 1

    eps = (await db_session.execute(select(Endpoint).where(Endpoint.assessment_id == assessment.id))).scalars().all()
    assert len(eps) == 4
    assert all(e.asset_id is not None for e in eps)

    techs = (await db_session.execute(select(Technology).where(Technology.assessment_id == assessment.id))).scalars().all()
    assert all(t.asset_id is not None for t in techs)
    assert any(t.version == "1.24" for t in techs)
    assert any(t.version == "1.18" for t in techs)

    assert job7.configuration_snapshot is not None
    assert job7.configuration_snapshot["orphaned_endpoints"] == 0
    assert job7.configuration_snapshot["orphaned_technologies"] == 0
    assert job7.configuration_snapshot["skipped_cap_assets"] == 1


@pytest.mark.asyncio
async def test_cve_dedupes_shared_tech_version_and_links_asset_urls(db_session, public_dns, monkeypatch) -> None:
    monkeypatch.setattr(db_session, "commit", db_session.flush)
    assessment = Assessment(
        assessment_code="VAPT-T2-CVE",
        name="CVE Dedup",
        organization="Lab Org",
        target_url="https://app.example.com",
        environment=Environment.STAGING,
        scan_profile=ScanProfile.STANDARD,
        authorization_confirmed=True,
    )
    db_session.add(assessment)
    await db_session.flush()

    a1 = Asset(assessment_id=assessment.id, asset_type="http_service", asset_value="https://app.example.com", canonical_key="http_service:https://app.example.com", scope_status="in_scope", is_primary=True, reachable=True)
    a2 = Asset(assessment_id=assessment.id, asset_type="http_service", asset_value="https://api.example.com", canonical_key="http_service:https://api.example.com", scope_status="in_scope", is_primary=False, reachable=True)
    db_session.add_all([a1, a2])
    await db_session.flush()
    db_session.add_all([
        Technology(assessment_id=assessment.id, asset_id=a1.id, technology_name="Express", normalized_name="express", version="4.17.1"),
        Technology(assessment_id=assessment.id, asset_id=a2.id, technology_name="Express", normalized_name="express", version="4.17.1"),
    ])
    job = ScanJob(assessment_id=assessment.id, module_name="vulnerability_assessment")
    db_session.add(job)
    await db_session.flush()

    cve_res = CVEAssessmentResult(
        technology_name="Express",
        detected_version="4.17.1",
        cves_checked=1,
        matches=[CVEMatch(cve_id="CVE-2024-29041", technology_name="Express", detected_version="4.17.1", cve_severity="HIGH", cvss_score=7.5, cvss_vector="", description="Redirect", is_known_exploited=False, kev_entry=None, published="2024-03-25", confidence="low")],
        source="nvd_cache",
    )
    orch = AssessmentOrchestrator(assessment.id, MagicMock())
    events = MagicMock()
    events.log = AsyncMock()
    events.gaps = []
    unavail = ToolAvailability(available=False, error="not installed")
    scope_snapshot = [{"scope_type": "domain", "scope_value": "example.com", "is_allowed": True}]

    with (
        patch("backend.integrations.zap_adapter.ZapAdapter.check_availability", return_value=unavail),
        patch("backend.integrations.nuclei_adapter.NucleiAdapter.check_availability", return_value=unavail),
        patch("backend.integrations.testssl_adapter.TestSSLAdapter.check_availability", return_value=unavail),
        patch("backend.modules.vulnerability_assessment.tls_assessment.check_tls_configuration", new_callable=AsyncMock, return_value=([], {})),
        patch("backend.modules.cve_intelligence.cve_assessment.assess_all_technologies", new_callable=AsyncMock, return_value=[cve_res]) as cve_mock,
    ):
        await orch._phase_vulnerability_assessment(db_session, job, assessment, scope_snapshot, events)

    # Queried NVD only ONCE for the shared (express, 4.17.1) pair, emitted for both affected assets
    assert cve_mock.await_count == 1
    assert len(cve_mock.call_args.args[0]) == 1
    findings = (await db_session.execute(select(Finding).where(Finding.assessment_id == assessment.id))).scalars().all()
    assert {f.affected_endpoint for f in findings} == {"https://app.example.com", "https://api.example.com"}


@pytest.mark.asyncio
async def test_bulk_promote_over_25_and_mid_scan_orchestrator_pickup(client: AsyncClient, db_session, public_dns, monkeypatch) -> None:
    monkeypatch.setattr(db_session, "commit", db_session.flush)
    a, _primary, _cand, _excl = await _create_completed_assessment(db_session)
    a.status = AssessmentStatus.RUNNING
    a.scan_profile = ScanProfile.PASSIVE  # max_secondary_assets = 3
    many_cands = []
    for i in range(30):
        c = Asset(
            assessment_id=a.id,
            asset_type="subdomain",
            asset_value=f"sub{i}.example.com",
            canonical_key=f"subdomain:sub{i}.example.com",
            host=f"sub{i}.example.com",
            scope_status=AssetScopeStatus.CANDIDATE.value,
            exposure_score=10,
            scan_status=AssetScanStatus.SKIPPED_SCOPE.value,
        )
        many_cands.append(c)
    db_session.add_all(many_cands)
    await db_session.flush()

    r_bulk = await client.post(
        f"/api/v1/assessments/{a.id}/assets/promote-bulk",
        json={"asset_ids": [c.id for c in many_cands], "confirm_authorization": True},
    )
    assert r_bulk.status_code == 200, r_bulk.text
    assert r_bulk.json()["promoted_count"] == 30

    # Orchestrator dynamically picks up newly promoted subdomains at the next phase boundary
    orch = AssessmentOrchestrator(a.id, MagicMock())
    original_snapshot = list(a.scope_snapshot or [])

    async def fake_probe_hosts(urls, timeout=10, concurrency=3, assessment_id=None):
        return [
            LiveHostResult(
                url=u,
                reachable=True,
                status_code=200,
                title="MidScan",
                response_headers={},
                discovery_source="httpx",
            )
            for u in urls
        ]

    with (
        patch(
            "backend.modules.reconnaissance.dns_discovery.resolve_hostnames",
            new_callable=AsyncMock,
            return_value=[DNSRecordResult(hostname="sub0.example.com", resolved=True, ipv4=["93.184.216.40"])],
        ),
        patch("backend.modules.reconnaissance.live_host_detection.probe_hosts", side_effect=fake_probe_hosts) as probe_mock,
    ):
        planned = await orch._resolve_planned_assets(db_session, a, original_snapshot)

    assert probe_mock.await_count == 1
    first_urls = set(probe_mock.call_args.args[0])
    assert any(p.is_primary for p in planned)
    # Bounded by PASSIVE max_secondary_assets = 3 (+1 primary = 4 max)
    assert len(planned) == 4
    assert a.scope_snapshot == original_snapshot
    # Subsequent call does not re-probe already-attempted promoted hosts
    with patch(
        "backend.modules.reconnaissance.dns_discovery.resolve_hostnames",
        new_callable=AsyncMock,
        return_value=[],
    ), patch(
        "backend.modules.reconnaissance.live_host_detection.probe_hosts",
        new_callable=AsyncMock,
        return_value=[],
    ) as second_probe:
        await orch._resolve_planned_assets(db_session, a, original_snapshot)
    if second_probe.await_count > 0:
        second_urls = set(second_probe.call_args.args[0])
        assert first_urls.isdisjoint(second_urls)
    logs = (await db_session.execute(select(ActivityLog).where(ActivityLog.assessment_id == a.id, ActivityLog.event_type == "mid_scan_scope_expansion"))).scalars().all()
    assert len(logs) == 1
