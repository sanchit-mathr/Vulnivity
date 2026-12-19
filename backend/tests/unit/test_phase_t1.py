"""Phase T1 regression tests: packaging, .env.example, CVE matching, tool config, and policy guards."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from backend.config import Settings
from backend.core.job_manager import JobManager
from backend.core.orchestrator import AssessmentOrchestrator
from backend.core.tool_config_loader import get_tool_config, load_tool_configs
from backend.database.models import AppSettings, Assessment, Environment, ScanJob, ScanProfile
from backend.integrations.base_adapter import ExecutionResult, ToolAvailability
from backend.integrations.katana_adapter import KatanaAdapter
from backend.modules.cve_intelligence.cve_assessment import CVEAssessmentResult
from backend.modules.cve_intelligence.version_matcher import CVEMatch


def test_requirements_declares_requests_and_packaging() -> None:
    req_path = Path(__file__).resolve().parents[3] / "requirements.txt"
    text = req_path.read_text(encoding="utf-8").lower()
    assert "requests==" in text or "requests>=" in text
    assert "packaging==" in text or "packaging>=" in text


def test_env_example_parses_with_settings() -> None:
    env_example = Path(__file__).resolve().parents[3] / ".env.example"
    assert env_example.is_file()
    parsed = Settings(_env_file=env_example)  # type: ignore[call-arg]
    assert parsed.cors_origins == ["http://localhost:5173", "http://127.0.0.1:5173"]
    assert parsed.ZAP_PORT == 8090


def test_consolidated_tool_config_and_katana_concurrency() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    assert (repo_root / "config" / "tool_config.yaml").is_file()
    assert not (repo_root / "tool_config.yaml").exists()

    configs = load_tool_configs(force_reload=True)
    for key in ("zap", "nuclei", "nmap", "subfinder", "httpx", "katana", "testssl"):
        assert key in configs
        assert configs[key]["timeout_seconds"] == 0

    katana_cfg = get_tool_config("katana")
    assert katana_cfg["concurrency"] == 10
    args = KatanaAdapter(executable_override="katana")._build_arguments(
        "https://example.com",
        {"rate_limit": 5, "concurrency": 12},
    )
    assert args[args.index("-c") + 1] == "12"
    assert args[args.index("-rl") + 1] == "5"


@pytest.mark.asyncio
async def test_cve_match_persists_finding_in_orchestrator(db_session) -> None:
    assessment = Assessment(
        assessment_code="VAPT-T1-CVE",
        name="CVE Test",
        organization="Test Org",
        target_url="https://example.com",
        environment=Environment.STAGING,
        scan_profile=ScanProfile.STANDARD,
        authorization_confirmed=True,
    )
    db_session.add(assessment)
    await db_session.flush()

    from backend.database.models import Technology

    tech = Technology(
        assessment_id=assessment.id,
        technology_name="Express",
        version="4.17.1",
        detection_source="headers",
        confidence="high",
    )
    db_session.add(tech)
    await db_session.flush()

    job = ScanJob(
        assessment_id=assessment.id,
        module_name="vulnerability_assessment",
    )
    db_session.add(job)
    await db_session.flush()

    cve_result = CVEAssessmentResult(
        technology_name="Express",
        detected_version="4.17.1",
        cves_checked=1,
        matches=[
            CVEMatch(
                cve_id="CVE-2024-29041",
                technology_name="Express",
                detected_version="4.17.1",
                cve_severity="HIGH",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
                description="Open redirect in Express.",
                is_known_exploited=False,
                kev_entry=None,
                published="2024-03-25",
                confidence="low",
            )
        ],
        source="nvd_cache",
    )

    orch = AssessmentOrchestrator(assessment.id, MagicMock())
    events = MagicMock()
    events.log = AsyncMock()
    events.gaps = []
    unavailable = ToolAvailability(available=False, error="not installed")

    with (
        patch("backend.integrations.zap_adapter.ZapAdapter.check_availability", return_value=unavailable),
        patch("backend.integrations.nuclei_adapter.NucleiAdapter.check_availability", return_value=unavailable),
        patch("backend.integrations.testssl_adapter.TestSSLAdapter.check_availability", return_value=unavailable),
        patch("backend.modules.vulnerability_assessment.tls_assessment.check_tls_configuration", new_callable=AsyncMock, return_value=([], {})),
        patch("backend.modules.cve_intelligence.cve_assessment.assess_all_technologies", new_callable=AsyncMock, return_value=[cve_result]),
    ):
        await orch._phase_vulnerability_assessment(db_session, job, assessment, [], events)

    from sqlalchemy import select

    from backend.database.models import Finding

    rows = (await db_session.execute(select(Finding).where(Finding.assessment_id == assessment.id))).scalars().all()
    assert len(rows) == 1
    assert rows[0].cve_ids == ["CVE-2024-29041"]
    assert getattr(rows[0].severity, "value", rows[0].severity) == "high"


@pytest.mark.asyncio
async def test_nuclei_disabled_tags_enforced_over_ui_prefs(db_session) -> None:
    assessment = Assessment(
        assessment_code="VAPT-T1-TAGS",
        name="Tag Guard Test",
        organization="Test Org",
        target_url="http://example.com",
        environment=Environment.STAGING,
        scan_profile=ScanProfile.STANDARD,
        authorization_confirmed=True,
    )
    db_session.add(assessment)
    db_session.add(
        AppSettings(
            key="nuclei_template_categories",
            value=json.dumps(["cves", "default-logins", "exposures"]),
        )
    )
    await db_session.flush()

    job = ScanJob(
        assessment_id=assessment.id,
        module_name="vulnerability_assessment",
    )
    db_session.add(job)
    await db_session.flush()

    orch = AssessmentOrchestrator(assessment.id, MagicMock())
    events = MagicMock()
    events.log = AsyncMock()
    events.gaps = []
    unavailable = ToolAvailability(available=False, error="not installed")
    nuclei_avail = ToolAvailability(available=True, executable_path="nuclei", version="v3.11.1")
    empty_res = ExecutionResult(True, 0, "", "", 0.1, tool_name="nuclei", tool_version="v3.11.1")

    with (
        patch("backend.integrations.zap_adapter.ZapAdapter.check_availability", return_value=unavailable),
        patch("backend.integrations.nuclei_adapter.NucleiAdapter.check_availability", return_value=nuclei_avail),
        patch("backend.integrations.nuclei_adapter.NucleiAdapter.scan_with_result", new_callable=AsyncMock, return_value=([], empty_res)) as nuclei_mock,
        patch("backend.integrations.testssl_adapter.TestSSLAdapter.check_availability", return_value=unavailable),
        patch("backend.modules.cve_intelligence.cve_assessment.assess_all_technologies", new_callable=AsyncMock, return_value=[]),
    ):
        await orch._phase_vulnerability_assessment(db_session, job, assessment, [], events)

    kwargs = nuclei_mock.call_args.kwargs
    assert "default-login" not in (kwargs["tags"] or [])
    assert "cve" in (kwargs["tags"] or [])
    assert "brute-force" in (kwargs["extra_excluded_tags"] or [])
    assert "default-login" in (kwargs["extra_excluded_tags"] or [])


@pytest.mark.asyncio
async def test_job_manager_respects_dynamic_max_concurrent_override() -> None:
    jm = JobManager(max_concurrent=2)
    gate = asyncio.Event()

    async def hold() -> None:
        await gate.wait()

    ok1 = await jm.submit("job-1", hold(), max_concurrent=1)
    assert ok1 is True

    coro2 = hold()
    ok2 = await jm.submit("job-2", coro2, max_concurrent=1)
    assert ok2 is False
    coro2.close()

    gate.set()
    await jm.wait_for("job-1", timeout=2)


@pytest.mark.asyncio
async def test_tool_manager_offloads_probe_and_caches_concurrent_calls() -> None:
    import threading

    from backend.core import tool_manager as tm_mod

    loop_thread_id = threading.get_ident()
    probe_threads: list[int] = []
    unavailable = ToolAvailability(available=False, error="not installed")

    def fake_probe() -> ToolAvailability:
        probe_threads.append(threading.get_ident())
        return unavailable

    zap_diag = {
        "executable": "zaproxy",
        "version": None,
        "installed": False,
        "readable": False,
        "installation": "missing",
        "error": "ZAP missing",
        "endpoint_error": None,
        "error_code": "TOOL-MISSING",
    }

    tm = tm_mod.ToolManager()
    with (
        patch.object(tm_mod._ADAPTER_MAP["nmap"], "check_availability", side_effect=fake_probe),
        patch.object(tm_mod._ADAPTER_MAP["nuclei"], "check_availability", return_value=unavailable),
        patch.object(tm_mod._ADAPTER_MAP["subfinder"], "check_availability", return_value=unavailable),
        patch.object(tm_mod._ADAPTER_MAP["httpx"], "check_availability", return_value=unavailable),
        patch.object(tm_mod._ADAPTER_MAP["katana"], "check_availability", return_value=unavailable),
        patch.object(tm_mod._ADAPTER_MAP["testssl"], "check_availability", return_value=unavailable),
        patch.object(tm_mod._ADAPTER_MAP["zap"], "inventory_diagnostic", return_value=zap_diag),
    ):
        first, second, third = await asyncio.gather(
            tm.check_all_tools(),
            tm.check_all_tools(),
            tm.check_all_tools(),
        )
        assert len(first) == len(tm_mod._TOOL_REGISTRY)
        assert first == second == third
        assert len(probe_threads) == 1
        assert probe_threads[0] != loop_thread_id

        await tm.check_all_tools(refresh=True)
        assert len(probe_threads) == 2


def test_find_wsl_testssl_uses_single_bounded_probe() -> None:
    import subprocess

    from backend.integrations.testssl_adapter import _find_wsl_testssl

    failed = MagicMock(returncode=1, stdout="")
    with (
        patch("backend.integrations.testssl_adapter.shutil.which", return_value="wsl"),
        patch("backend.integrations.testssl_adapter.subprocess.run", return_value=failed) as run_mock,
    ):
        assert _find_wsl_testssl() is None
        assert run_mock.call_count == 1
        assert run_mock.call_args.kwargs["stdin"] is subprocess.DEVNULL
        assert run_mock.call_args.kwargs["timeout"] == 2
