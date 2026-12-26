"""Comprehensive tests for tool integration fixes, profile enforcement, and Phase 4-6 flows."""

from __future__ import annotations

import asyncio
import http.server
import json
import threading
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from backend.config import settings
from backend.core.scan_profile_loader import get_profile_config, load_scan_profiles
from backend.core.tool_config_loader import get_tool_config, load_tool_configs
from backend.core.tool_manager import _ADAPTER_MAP
from backend.integrations.base_adapter import ExecutionResult, ToolAvailability
from backend.integrations.httpx_adapter import HttpxAdapter
from backend.integrations.katana_adapter import KatanaAdapter
from backend.integrations.nuclei_adapter import NucleiAdapter
from backend.integrations.testssl_adapter import TestSSLAdapter
from backend.integrations.zap_adapter import ZapAdapter
from backend.modules.reconnaissance.dns_discovery import resolve_hostnames
from backend.modules.vulnerability_assessment.tls_assessment import check_tls_configuration


class TestToolConfigAndProfiles:
    def test_default_zap_port_differs_from_app_port(self):
        assert settings.ZAP_PORT != settings.app_port

    def test_tool_config_loader_reads_yaml(self):
        configs = load_tool_configs(force_reload=True)
        assert "nuclei" in configs
        assert "zap" in configs
        nuclei_cfg = get_tool_config("nuclei")
        assert "cve" in nuclei_cfg["approved_tags"]

    def test_scan_profile_loader_enforces_three_profiles(self):
        data = load_scan_profiles(force_reload=True)
        assert set(data["profiles"].keys()) >= {"passive", "standard", "comprehensive"}
        passive = get_profile_config("passive")
        standard = get_profile_config("standard")
        comp = get_profile_config("comprehensive")

        assert passive["active_scanning"] is False
        assert passive["nmap_enabled"] is False
        assert passive["zap_active"] is False
        assert standard["active_scanning"] is True
        assert standard["nmap_enabled"] is True
        assert standard["zap_active"] is True
        assert comp["crawl_depth"] >= standard["crawl_depth"] >= passive["crawl_depth"]
        assert comp["max_urls"] >= standard["max_urls"] >= passive["max_urls"]


class TestProjectDiscoveryAdapters:
    def test_nuclei_uses_jsonl_not_json_and_strips_warning(self, tmp_path):
        adapter = NucleiAdapter(executable_override=str(tmp_path / "nuclei.exe"))
        args = adapter._build_arguments(
            "https://example.com",
            {"tags": ["cve", "exposure"], "rate_limit": 5},
        )
        assert "-jsonl" in args
        assert "-json" not in args
        assert "-duc" in args
        assert "-rl" in args and "5" in args
        assert "-tags" in args and "cve,exposure" in args

        fake_probe = MagicMock()
        fake_probe.stdout = ""
        fake_probe.stderr = (
            "WARNING: sonic/ast fallback\n"
            "\x1b[34m[INF]\x1b[0m Nuclei Engine Version: v3.11.1\n"
        )
        fake_exe = tmp_path / "nuclei.exe"
        fake_exe.write_text("exe")
        with patch("os.path.isfile", return_value=True), \
             patch("subprocess.run", return_value=fake_probe):
            adapter._cached_availability = None
            avail = adapter.check_availability()
        assert avail.available
        assert avail.version == "[INF] Nuclei Engine Version: v3.11.1"

    @pytest.mark.asyncio
    async def test_nuclei_scan_with_result_preserves_exit_code_and_version(self, tmp_path):
        adapter = NucleiAdapter(executable_override=str(tmp_path / "nuclei.exe"))
        raw = ExecutionResult(
            success=True,
            exit_code=0,
            stdout=json.dumps({
                "template-id": "http-missing-security-headers",
                "info": {"name": "Missing Headers", "severity": "info", "reference": "https://owasp.org"},
                "matched-at": "https://example.com",
            }),
            stderr="",
            duration_seconds=0.5,
            tool_name="nuclei",
        )
        avail = ToolAvailability(available=True, executable_path="nuclei", version="v3.11.1")
        with patch.object(adapter, "check_availability", return_value=avail), \
             patch.object(adapter, "execute", new_callable=AsyncMock, return_value=raw):
            findings, res = await adapter.scan_with_result("https://example.com")
        assert len(findings) == 1
        assert findings[0]["references"] == ["https://owasp.org"]
        assert res.exit_code == 0
        assert res.tool_version == "v3.11.1"

    def test_katana_uses_jsonl_crawl_duration_and_extracts_forms(self):
        adapter = KatanaAdapter(executable_override="katana")
        args = adapter._build_arguments("https://example.com", {"depth": 2, "rate_limit": 5, "crawl_duration": 30})
        assert "-jsonl" in args
        assert "-json" not in args
        assert "-ef" not in args
        assert "-fr" in args
        ct_idx = args.index("-ct")
        assert args[ct_idx + 1] == "30s"

        sample = json.dumps({
            "request": {"method": "GET", "endpoint": "https://example.com/"},
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "forms": [{"method": "POST", "action": "/login", "parameters": ["username", "password"]}],
            },
        })
        raw = ExecutionResult(True, 0, sample, "", 1.0, tool_name="katana")
        parsed = adapter.parse_output(raw)
        eps = adapter.normalize_findings(parsed)
        assert len(eps) == 2
        form_ep = next(e for e in eps if e["method"] == "POST")
        assert form_ep["url"] == "https://example.com/login"
        assert set(form_ep["parameters"].keys()) == {"username", "password"}

    def test_httpx_normalizes_header_key_and_passes_headers_flag(self):
        adapter = HttpxAdapter(executable_override="httpx")
        args = adapter._build_arguments("https://example.com", {})
        assert "-include-response-header" in args
        assert "-include-chain" in args

        sample = json.dumps({
            "url": "https://example.com",
            "status_code": 200,
            "header": {"x_powered_by": "Express", "content_type": "text/html"},
            "tech": ["Express"],
            "failed": False,
        })
        raw = ExecutionResult(True, 0, sample, "", 0.2, tool_name="httpx")
        assets = adapter.normalize_findings(adapter.parse_output(raw))
        assert assets[0]["response_headers"]["x-powered-by"] == "Express"


class TestZapAndTestSSLAndToolManager:
    def test_testssl_registered_in_tool_manager(self):
        assert "testssl" in _ADAPTER_MAP
        assert isinstance(_ADAPTER_MAP["testssl"], TestSSLAdapter)

    def test_zap_configure_context_uses_same_context_name(self, monkeypatch):
        monkeypatch.setattr(settings, "app_port", 8080)
        monkeypatch.setattr(settings, "ZAP_PORT", 8090)
        adapter = ZapAdapter()
        calls = []

        def fake_get(url, params=None, timeout=10):
            calls.append((url, dict(params or {})))
            resp = MagicMock()
            resp.raise_for_status = MagicMock()
            resp.json.return_value = {"contextId": "7"}
            return resp

        with patch("backend.integrations.zap_adapter.requests.get", side_effect=fake_get):
            ctx_id = adapter.configure_context("https://example.com", excluded_patterns=[".*/logout.*"])
        assert ctx_id == "7"
        assert len(calls) == 3
        names = {c[1]["contextName"] for c in calls}
        assert len(names) == 1

    def test_zap_start_daemon_sets_cwd_and_prefers_bat_on_windows(self, tmp_path, monkeypatch):
        monkeypatch.setattr(settings, "app_port", 8080)
        monkeypatch.setattr(settings, "ZAP_PORT", 8090)
        zap_dir = tmp_path / "Zed Attack Proxy"
        zap_dir.mkdir()
        exe = zap_dir / "ZAP.exe"
        bat = zap_dir / "zap.bat"
        exe.write_text("exe")
        bat.write_text("bat")
        adapter = ZapAdapter(executable_override=str(exe))

        fake_proc = MagicMock()
        fake_proc.poll.return_value = None
        fake_proc.pid = 99999

        with patch("backend.integrations.zap_adapter.os.name", "nt"), \
             patch("backend.integrations.zap_adapter.subprocess.Popen", return_value=fake_proc) as popen_mock, \
             patch.object(adapter, "connect", return_value=True):
            adapter.start_daemon(timeout=5)

        kwargs = popen_mock.call_args.kwargs
        cmd = popen_mock.call_args.args[0]
        assert kwargs["cwd"] == str(zap_dir)
        assert cmd[0] == str(bat)
        assert "-silent" in cmd
        assert adapter._started_by_us is True

    def test_zap_start_daemon_prefers_direct_java_when_jar_present(self, tmp_path, monkeypatch):
        monkeypatch.setattr(settings, "app_port", 8080)
        monkeypatch.setattr(settings, "ZAP_PORT", 8090)
        zap_dir = tmp_path / "Zed Attack Proxy"
        zap_dir.mkdir()
        bat = zap_dir / "zap.bat"
        jar = zap_dir / "zap-2.17.1.jar"
        bat.write_text("bat")
        jar.write_text("jar")
        adapter = ZapAdapter(executable_override=str(bat))

        fake_proc = MagicMock()
        fake_proc.poll.return_value = None
        fake_proc.pid = 88888

        with patch("shutil.which", return_value="C:\\Java\\bin\\java.exe"), \
             patch("backend.integrations.zap_adapter.subprocess.Popen", return_value=fake_proc) as popen_mock, \
             patch.object(adapter, "connect", return_value=True):
            adapter.start_daemon(timeout=5)

        cmd = popen_mock.call_args.args[0]
        assert cmd[0] == "C:\\Java\\bin\\java.exe"
        assert "-jar" in cmd and "zap-2.17.1.jar" in cmd
        assert "-silent" in cmd

    @pytest.mark.asyncio
    async def test_testssl_scan_with_result_returns_tuple(self):
        adapter = TestSSLAdapter(executable_override="testssl.sh")
        raw = ExecutionResult(True, 0, "[]", "", 0.1, tool_name="testssl")
        avail = ToolAvailability(available=True, executable_path="testssl.sh", version="3.0")
        with patch.object(adapter, "check_availability", return_value=avail), \
             patch.object(adapter, "execute", new_callable=AsyncMock, return_value=raw):
            findings, res = await adapter.scan_with_result("https://example.com")
        assert findings == []
        assert res.exit_code == 0
        assert res.tool_version == "3.0"


class TestReconAndTLSAndValidation:
    @pytest.mark.asyncio
    async def test_dns_resolve_localhost(self):
        res = await resolve_hostnames(["localhost"])
        assert len(res) == 1
        assert res[0].resolved is True
        assert res[0].ipv4 or res[0].ipv6

    @pytest.mark.asyncio
    async def test_native_tls_skips_http_target(self):
        findings, meta = await check_tls_configuration("http://127.0.0.1:8000")
        assert findings == []
        assert meta["checked"] is False

    @pytest.mark.asyncio
    async def test_endpoint_mapper_discovers_forms_and_js_api_routes(self):
        from backend.core.scope_manager import ScopeManager
        from backend.modules.mapping.endpoint_mapper import _discover_html_js_api_surface

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/app.js":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.end_headers()
                    self.wfile.write(b'fetch("/api/v1/users");')
                    return
                if self.path == "/openapi.json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"openapi":"3.0.0"}')
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(
                    b'<html><script src="/app.js"></script>'
                    b'<a href="/about?ref=home">About</a>'
                    b'<form action="/submit" method="POST"><input name="email"></form></html>'
                )

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{port}/"
            scope = ScopeManager([{"scope_type": "ip_address", "scope_value": "127.0.0.1", "is_allowed": True}])
            eps = await _discover_html_js_api_surface(url, scope, probe_api_docs=True)
            paths_methods = {(e.path, e.method, e.discovery_source) for e in eps}
            assert ("/submit", "POST", "html_form") in paths_methods
            assert ("/app.js", "GET", "js_reference") in paths_methods
            assert ("/api/v1/users", "GET", "js_api_pattern") in paths_methods
            assert ("/openapi.json", "GET", "api_discovery") in paths_methods
        finally:
            srv.shutdown()

    @pytest.mark.asyncio
    async def test_orchestrator_passive_profile_skips_nmap_and_zap_active(self):
        from backend.core.orchestrator import AssessmentOrchestrator

        orch = AssessmentOrchestrator("aid", MagicMock())
        assessment = MagicMock()
        assessment.target_url = "https://example.com"
        assessment.scan_profile = "passive"
        job = MagicMock()
        job.configuration_snapshot = {}
        events = MagicMock()
        events.log = AsyncMock()
        events.gaps = []
        db = AsyncMock()
        db.flush = AsyncMock()

        zap_avail = ToolAvailability(available=True, executable_path="zap.bat")
        unavailable = ToolAvailability(available=False, error="not installed")

        with patch("backend.integrations.zap_adapter.ZapAdapter.check_availability", return_value=zap_avail), \
             patch("backend.integrations.zap_adapter.ZapAdapter.ensure_running") as ensure_mock, \
             patch("backend.integrations.zap_adapter.ZapAdapter.run_passive_scan", return_value=[]) as passive_mock, \
             patch("backend.integrations.zap_adapter.ZapAdapter.run_active_scan") as active_mock, \
             patch("backend.integrations.zap_adapter.ZapAdapter.stop_daemon") as stop_mock, \
             patch("backend.integrations.nuclei_adapter.NucleiAdapter.check_availability", return_value=unavailable), \
             patch("backend.integrations.testssl_adapter.TestSSLAdapter.check_availability", return_value=unavailable), \
             patch("backend.modules.vulnerability_assessment.tls_assessment.check_tls_configuration", new_callable=AsyncMock, return_value=([], {})), \
             patch("backend.core.finding_normalizer.persist_findings_batch", new_callable=AsyncMock, return_value=0), \
             patch("backend.core.event_manager.record_operation"):
            await orch._phase_vulnerability_assessment(db, job, assessment, [], events)

        ensure_mock.assert_called_once()
        passive_mock.assert_called_once()
        active_mock.assert_not_called()
        stop_mock.assert_called_once()

    @pytest.mark.asyncio
    async def test_orchestrator_standard_profile_runs_zap_active_scan(self):
        from backend.core.orchestrator import AssessmentOrchestrator

        orch = AssessmentOrchestrator("aid", MagicMock())
        assessment = MagicMock()
        assessment.target_url = "https://example.com"
        assessment.scan_profile = "standard"
        job = MagicMock()
        job.configuration_snapshot = {}
        events = MagicMock()
        events.log = AsyncMock()
        events.gaps = []
        db = AsyncMock()
        db.flush = AsyncMock()
        db.execute = AsyncMock(return_value=MagicMock(scalars=lambda: MagicMock(all=lambda: [])))

        zap_avail = ToolAvailability(available=True, executable_path="zap.bat")
        unavailable = ToolAvailability(available=False, error="not installed")

        with patch("backend.integrations.zap_adapter.ZapAdapter.check_availability", return_value=zap_avail), \
             patch("backend.integrations.zap_adapter.ZapAdapter.ensure_running"), \
             patch("backend.integrations.zap_adapter.ZapAdapter.run_passive_scan", return_value=[]), \
             patch("backend.integrations.zap_adapter.ZapAdapter.configure_context", return_value="1") as ctx_mock, \
             patch("backend.integrations.zap_adapter.ZapAdapter.run_active_scan", return_value=[]) as active_mock, \
             patch("backend.integrations.zap_adapter.ZapAdapter.stop_daemon"), \
             patch("backend.integrations.nuclei_adapter.NucleiAdapter.check_availability", return_value=unavailable), \
             patch("backend.integrations.testssl_adapter.TestSSLAdapter.check_availability", return_value=unavailable), \
             patch("backend.modules.vulnerability_assessment.tls_assessment.check_tls_configuration", new_callable=AsyncMock, return_value=([], {})), \
             patch("backend.core.finding_normalizer.persist_findings_batch", new_callable=AsyncMock, return_value=0), \
             patch("backend.core.event_manager.record_operation"):
            await orch._phase_vulnerability_assessment(db, job, assessment, [], events)

        ctx_mock.assert_called_once()
        active_mock.assert_called_once_with("https://example.com", "1")

    @pytest.mark.asyncio
    async def test_validate_finding_requires_rationale_for_false_positive(self, client):
        a_resp = await client.post("/api/v1/assessments", json={
            "name": "Rationale Test",
            "organization": "Test",
            "target_url": "https://example.com",
            "scan_profile": "passive",
            "authorization_confirmed": True,
        })
        aid = a_resp.json()["id"]
        f_resp = await client.post("/api/v1/findings", json={
            "assessment_id": aid,
            "title": "Sample Finding",
            "severity": "low",
            "affected_endpoint": "https://example.com/",
            "discovered_by": "manual",
        })
        fid = f_resp.json()["id"]

        bad = await client.post(f"/api/v1/findings/{fid}/validate?validation_status=false_positive")
        assert bad.status_code == 422

        good = await client.post(
            f"/api/v1/findings/{fid}/validate?validation_status=false_positive&notes=Header+set+at+CDN"
        )
        assert good.status_code == 200
        assert good.json()["validation_status"] == "false_positive"


class TestUnlimitedScanDurations:

    def test_katana_omits_crawl_duration_by_default(self):
        adapter = KatanaAdapter(executable_override="katana")
        args = adapter._build_arguments("https://example.com", {})
        assert "-ct" not in args

    @pytest.mark.asyncio
    async def test_base_adapter_unlimited_timeout_and_explicit_timeout(self):
        from backend.integrations.base_adapter import BaseScannerAdapter

        class DummyAdapter(BaseScannerAdapter):
            EXECUTABLE_NAMES = ["dummy"]

            @property
            def tool_name(self) -> str:
                return "dummy"

            def _build_arguments(self, target: str, config: dict) -> list[str]:
                return ["dummy", target]

            def parse_output(self, raw):
                return []

            def normalize_findings(self, parsed):
                return []

        adapter = DummyAdapter()
        assert adapter.DEFAULT_TIMEOUT is None
        avail = ToolAvailability(available=True, executable_path="dummy")

        proc_ok = MagicMock()
        proc_ok.returncode = 0
        proc_ok.communicate = AsyncMock(return_value=(b"ok", b""))

        with patch.object(adapter, "check_availability", return_value=avail), \
             patch("asyncio.create_subprocess_exec", new_callable=AsyncMock, return_value=proc_ok), \
             patch("asyncio.wait_for", new_callable=AsyncMock) as wait_for_mock:
            res = await adapter.execute("https://example.com")

        assert res.success is True
        assert res.stdout == "ok"
        wait_for_mock.assert_not_called()

        proc_slow = MagicMock()
        proc_slow.returncode = None
        proc_slow.kill = MagicMock()
        proc_slow.communicate = AsyncMock(return_value=(b"", b""))

        with patch.object(adapter, "check_availability", return_value=avail), \
             patch("asyncio.create_subprocess_exec", new_callable=AsyncMock, return_value=proc_slow), \
             patch("asyncio.wait_for", new_callable=AsyncMock, side_effect=asyncio.TimeoutError):
            timed_out = await adapter.execute("https://example.com", timeout=5)

        assert timed_out.success is False
        assert "5s" in (timed_out.error or "")
        proc_slow.kill.assert_called_once()

    def test_zap_waiters_wait_without_timeout_and_honor_cancel(self):
        from backend.integrations.zap_adapter import ZapAdapter

        zap = ZapAdapter()
        assert zap.DEFAULT_TIMEOUT is None

        resp_running = MagicMock(ok=True)
        resp_running.json.return_value = {"status": "50"}
        resp_done = MagicMock(ok=True)
        resp_done.json.return_value = {"status": "100"}

        with patch("backend.integrations.zap_adapter.requests.get", side_effect=[resp_running, resp_done]) as get_mock, \
             patch("backend.integrations.zap_adapter.time.sleep"):
            zap._wait_for_spider("1")
        assert get_mock.call_count == 2

        stop_resp = MagicMock(ok=True)
        with patch("backend.integrations.zap_adapter.requests.get", return_value=stop_resp) as cancel_get:
            zap._wait_for_active_scan("7", cancel_check=lambda: True)
        cancel_get.assert_called_once()
        assert "/JSON/ascan/action/stop/" in cancel_get.call_args[0][0]

    @pytest.mark.asyncio
    async def test_settings_allows_zero_max_scan_duration(self, db_session):
        from fastapi import HTTPException

        from backend.api.routes.settings import update_setting
        from backend.core.settings_service import get_effective_settings

        res = await update_setting("max_scan_duration", "0", db=db_session)
        assert res["value"] == "0"

        effective = await get_effective_settings(db_session)
        assert effective["max_scan_duration_seconds"] == 0

        with pytest.raises(HTTPException) as exc_info:
            await update_setting("max_scan_duration", "-1", db=db_session)
        assert exc_info.value.status_code == 422

    def test_orchestrator_uses_zero_duration_limits_by_default(self):
        from backend.core.tool_config_loader import get_tool_config

        assert settings.max_scan_duration_seconds == 0
        for profile in ("passive", "standard", "comprehensive"):
            assert get_profile_config(profile)["max_duration_seconds"] == 0
        for tool in ("nmap", "subfinder", "httpx", "katana", "nuclei", "zap", "testssl"):
            assert get_tool_config(tool)["timeout_seconds"] == 0


class TestZapRuntimeBudgetAndMappingRecords:

    def test_zap_start_daemon_resolves_relative_temp_dir(self, tmp_path, monkeypatch):
        from pathlib import Path

        from backend.integrations.zap_adapter import ZapAdapter

        monkeypatch.setattr(settings, "app_port", 8080)
        monkeypatch.setattr(settings, "ZAP_PORT", 8090)
        monkeypatch.setattr(settings, "temp_dir", Path("data/temporary"))
        zap_dir = tmp_path / "Zed Attack Proxy"
        zap_dir.mkdir()
        bat = zap_dir / "zap.bat"
        bat.write_text("bat")
        adapter = ZapAdapter(executable_override=str(bat))
        fake_proc = MagicMock(poll=MagicMock(return_value=None), pid=12345)

        with patch("backend.integrations.zap_adapter.subprocess.Popen", return_value=fake_proc) as popen_mock, \
             patch.object(adapter, "connect", return_value=True):
            adapter.start_daemon(timeout=5)

        cmd = popen_mock.call_args.args[0]
        dir_arg = cmd[cmd.index("-dir") + 1]
        assert Path(dir_arg).is_absolute()

    @pytest.mark.asyncio
    async def test_zap_runtime_budget_warns_and_saves_partial_findings(self, db_session):
        from unittest.mock import patch

        from sqlalchemy import select

        from backend.core.orchestrator import AssessmentOrchestrator
        from backend.database.models import (
            ActivityLog,
            Assessment,
            Environment,
            Finding,
            ScanJob,
            ScanProfile,
        )
        from backend.integrations.zap_adapter import ZapAdapter

        # Unit check on adapter budget expiry calling stop + keeping alerts
        adapter = ZapAdapter()
        clock = iter([100.0, 125.0, 125.0])
        stop_resp = MagicMock(ok=True)
        with patch("backend.integrations.zap_adapter.time.monotonic", side_effect=lambda: next(clock)), \
             patch("backend.integrations.zap_adapter.requests.get", return_value=stop_resp) as get_mock:
            adapter.set_runtime_budget(20)
            adapter._wait_for_active_scan("42")
        assert adapter.runtime_timed_out is True
        assert "/JSON/ascan/action/stop/" in get_mock.call_args[0][0]

        # Orchestrator saves partial ZAP findings + logs warning without failing Phase 6
        assessment = Assessment(
            assessment_code="VAPT-ZAP-PARTIAL",
            name="ZAP Partial Timeout",
            organization="Test Org",
            target_url="http://example.com",
            environment=Environment.STAGING,
            scan_profile=ScanProfile.PASSIVE,
            authorization_confirmed=True,
        )
        db_session.add(assessment)
        await db_session.flush()
        job = ScanJob(assessment_id=assessment.id, module_name="vulnerability_assessment")
        db_session.add(job)
        await db_session.flush()

        orch = AssessmentOrchestrator(assessment.id, MagicMock())
        events = MagicMock()
        events.log = AsyncMock()
        events.gaps = []
        partial_alert = [{
            "alert_name": "X-Content-Type-Options Header Missing",
            "risk": "Low",
            "confidence": "Medium",
            "url": "http://example.com/",
            "cwe_id": "693",
        }]
        zap_avail = ToolAvailability(available=True, executable_path="zap.bat")
        unavailable = ToolAvailability(available=False, error="not installed")

        def run_partial(self_adapter, _target):
            self_adapter.runtime_timed_out = True
            self_adapter.timed_out_stage = "Spider scan 1"
            return partial_alert

        with patch("backend.integrations.zap_adapter.ZapAdapter.check_availability", return_value=zap_avail), \
             patch("backend.integrations.zap_adapter.ZapAdapter.ensure_running"), \
             patch("backend.integrations.zap_adapter.ZapAdapter.stop_daemon"), \
             patch("backend.integrations.zap_adapter.ZapAdapter.run_passive_scan", new=run_partial), \
             patch("backend.integrations.nuclei_adapter.NucleiAdapter.check_availability", return_value=unavailable), \
             patch("backend.integrations.testssl_adapter.TestSSLAdapter.check_availability", return_value=unavailable):
            await orch._phase_vulnerability_assessment(db_session, job, assessment, [], events)

        saved_findings = (await db_session.scalars(select(Finding).where(Finding.assessment_id == assessment.id))).all()
        assert len(saved_findings) == 1
        assert saved_findings[0].discovered_by == "zap"
        zap_rec = next(r for r in job.configuration_snapshot["scanner_records"] if r["scanner"] == "zap")
        assert zap_rec["state"] == "returned"
        warn_calls = [c for c in events.log.call_args_list if c.args and c.args[0] == "zap_partial_timeout"]
        assert len(warn_calls) == 1
        assert "runtime limit" in warn_calls[0].args[1]
        _ = ActivityLog

    @pytest.mark.asyncio
    async def test_endpoint_mapping_records_per_source_outcomes(self, db_session):
        from backend.core.event_manager import mapping_summary
        from backend.core.orchestrator import AssessmentOrchestrator
        from backend.database.models import Assessment, Environment, ScanJob, ScanProfile
        from backend.modules.mapping.endpoint_mapper import DiscoveredEndpoint

        assessment = Assessment(
            assessment_code="VAPT-MAP-REC",
            name="Mapping Records",
            organization="Test Org",
            target_url="https://example.com",
            environment=Environment.STAGING,
            scan_profile=ScanProfile.STANDARD,
            authorization_confirmed=True,
        )
        db_session.add(assessment)
        await db_session.flush()
        job = ScanJob(assessment_id=assessment.id, module_name="endpoint_mapping")
        db_session.add(job)
        await db_session.flush()

        fake_eps = [
            DiscoveredEndpoint("https://example.com/a", "/a", "GET", 200, None, {}, "katana"),
            DiscoveredEndpoint("https://example.com/b", "/b", "GET", 200, None, {}, "html_link"),
        ]
        orch = AssessmentOrchestrator(assessment.id, MagicMock())
        events = MagicMock()
        events.log = AsyncMock()
        events.gaps = []

        with patch("backend.modules.mapping.endpoint_mapper.map_endpoints", new_callable=AsyncMock, return_value=(fake_eps, None)):
            await orch._phase_endpoint_mapping(db_session, job, assessment, [{"scope_type": "url", "scope_value": "https://example.com", "is_allowed": True}], events)

        summary = mapping_summary(job.configuration_snapshot) or ""
        assert "returned 2 endpoints and saved 2." in summary
        assert "Individual source outcomes were not recorded." not in summary
        scanners = {r["scanner"] for r in job.configuration_snapshot["scanner_records"]}
        assert scanners == {"katana", "native_mapper"}
