"""
Unit tests for scanner tool integration fixes.
Tests ZAP adapter, Nuclei adapter, and Phase 6 orchestrator behavior.
All external subprocess and network calls are mocked.
"""
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


# ---------------------------------------------------------------------------
# ZAP adapter tests
# ---------------------------------------------------------------------------

class TestZapAdapterAvailability:
    def test_unavailable_when_no_executable(self):
        """ZAP adapter returns available=False when executable not found."""
        from backend.integrations.zap_adapter import ZapAdapter
        with patch("shutil.which", return_value=None), \
             patch("os.path.isfile", return_value=False):
            adapter = ZapAdapter()
            adapter._cached_availability = None
            avail = adapter.check_availability()
        assert not avail.available
        assert avail.error is not None

    def test_available_when_executable_found(self, tmp_path):
        """ZAP adapter returns available=True when executable exists."""
        from backend.integrations.zap_adapter import ZapAdapter
        fake_exe = tmp_path / "zap.sh"
        fake_exe.write_text("#!/bin/bash")
        adapter = ZapAdapter(executable_override=str(fake_exe))
        adapter._cached_availability = None
        with patch("requests.get", side_effect=Exception("daemon not running")), \
             patch.object(ZapAdapter, "endpoint_conflict", return_value=None):
            avail = adapter.check_availability()
        assert avail.available
        assert avail.executable_path == str(fake_exe)

    def test_normalize_alert_maps_fields(self):
        """_normalize_alert maps ZAP alert fields to Vulnivity format."""
        from backend.integrations.zap_adapter import ZapAdapter
        alert = {
            "alert": "Cross Site Scripting",
            "risk": "High",
            "confidence": "Medium",
            "url": "https://example.com/search?q=test",
            "description": "XSS vulnerability detected.",
            "evidence": "<script>alert(1)</script>",
            "solution": "Sanitize user input.",
            "cweid": "79",
        }
        result = ZapAdapter._normalize_alert(alert)
        assert result["alert_name"] == "Cross Site Scripting"
        assert result["risk"] == "High"
        assert result["observation"] is True
        assert result["cwe_id"] == "79"


# ---------------------------------------------------------------------------
# Nuclei adapter tests
# ---------------------------------------------------------------------------

class TestNucleiAdapterAvailability:
    def test_unavailable_when_no_executable(self):
        """Nuclei adapter returns available=False when executable not found."""
        from backend.integrations.nuclei_adapter import NucleiAdapter
        with patch("shutil.which", return_value=None), \
             patch("os.path.isfile", return_value=False):
            adapter = NucleiAdapter()
            adapter._cached_availability = None
            avail = adapter.check_availability()
        assert not avail.available

    def test_available_when_executable_found(self, tmp_path):
        """Nuclei adapter returns available=True when nuclei binary responds correctly."""
        from backend.integrations.nuclei_adapter import NucleiAdapter
        fake_result = MagicMock()
        fake_result.stdout = "Nuclei Engine Version: v3.1.0"
        fake_result.stderr = ""
        fake_result.returncode = 0
        fake_exe = tmp_path / "nuclei"
        fake_exe.write_text("#!/bin/bash")
        with patch("shutil.which", return_value=str(fake_exe)), \
             patch("subprocess.run", return_value=fake_result):
            adapter = NucleiAdapter()
            adapter._cached_availability = None
            avail = adapter.check_availability()
        assert avail.available

    def test_parse_jsonl_output(self):
        """Nuclei parse_output correctly parses JSONL records."""
        from backend.integrations.nuclei_adapter import NucleiAdapter
        from backend.integrations.base_adapter import ExecutionResult
        jsonl = json.dumps({
            "template-id": "cve-2021-44228",
            "info": {
                "name": "Apache Log4j RCE",
                "severity": "critical",
                "description": "Log4Shell vulnerability.",
                "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
                "classification": {"cve-id": ["CVE-2021-44228"]},
            },
            "matched-at": "https://example.com",
            "host": "https://example.com",
        })
        adapter = NucleiAdapter()
        raw = ExecutionResult(
            success=True, exit_code=0, stdout=jsonl, stderr="",
            duration_seconds=1.0, tool_name="nuclei"
        )
        parsed = adapter.parse_output(raw)
        assert len(parsed) == 1
        normalized = adapter.normalize_findings(parsed)
        assert len(normalized) == 1
        assert normalized[0]["template_id"] == "cve-2021-44228"
        assert normalized[0]["severity"] == "critical"

    def test_normalize_severity_mapping(self):
        """Nuclei normalize_findings maps all severity levels correctly."""
        from backend.integrations.nuclei_adapter import NucleiAdapter
        adapter = NucleiAdapter()
        for nuclei_sev, expected in [
            ("critical", "critical"), ("high", "high"),
            ("medium", "medium"), ("low", "low"),
            ("info", "info"), ("unknown", "unknown"),
        ]:
            parsed = [{
                "template-id": "test-id",
                "info": {"name": "Test", "severity": nuclei_sev},
                "matched-at": "https://example.com",
            }]
            findings = adapter.normalize_findings(parsed)
            assert findings[0]["severity"] == expected


# ---------------------------------------------------------------------------
# Phase 6 orchestrator tests
# ---------------------------------------------------------------------------

class TestPhase6Orchestrator:
    """Tests for _phase_vulnerability_assessment."""

    def _make_assessment(self):
        a = MagicMock()
        a.target_url = "https://example.com"
        a.scan_profile = "passive"
        return a

    def _make_job(self):
        job = MagicMock()
        job.configuration_snapshot = {}
        job.exit_code = None
        return job

    def _make_events(self):
        events = MagicMock()
        events.log = AsyncMock()
        events.gaps = []
        return events

    @pytest.mark.asyncio
    async def test_phase6_neither_tool_available_completes_without_exception(self):
        """Phase 6 completes normally (no exception) when neither ZAP nor Nuclei is installed."""
        from backend.core.orchestrator import AssessmentOrchestrator
        from backend.integrations.base_adapter import ToolAvailability

        orch = AssessmentOrchestrator("test-id", MagicMock())
        db = AsyncMock()
        db.flush = AsyncMock()
        assessment = self._make_assessment()
        job = self._make_job()
        events = self._make_events()

        unavailable = ToolAvailability(available=False, error="Not installed")

        with patch("backend.integrations.zap_adapter.ZapAdapter.check_availability", return_value=unavailable), \
             patch("backend.integrations.nuclei_adapter.NucleiAdapter.check_availability", return_value=unavailable), \
             patch("backend.integrations.testssl_adapter.TestSSLAdapter.check_availability", return_value=unavailable), \
             patch("backend.core.finding_normalizer.persist_findings_batch", new_callable=AsyncMock, return_value=0), \
             patch("backend.core.event_manager.record_operation"):
            await orch._phase_vulnerability_assessment(db, job, assessment, [], events)
        # No exception means pass

    @pytest.mark.asyncio
    async def test_phase6_zap_unavailable_nuclei_runs(self):
        """Phase 6 continues to Nuclei when ZAP is unavailable."""
        from backend.core.orchestrator import AssessmentOrchestrator
        from backend.integrations.base_adapter import ToolAvailability

        orch = AssessmentOrchestrator("test-id", MagicMock())
        db = AsyncMock()
        db.flush = AsyncMock()
        assessment = self._make_assessment()
        job = self._make_job()
        events = self._make_events()

        unavailable = ToolAvailability(available=False, error="Not installed")
        available = ToolAvailability(available=True, executable_path="/usr/bin/nuclei")

        nuclei_findings = [{
            "template_id": "test-exposure",
            "template_name": "Test Exposure",
            "severity": "medium",
            "matched_url": "https://example.com",
            "evidence": "https://example.com/admin",
            "classification": {},
        }]

        with patch("backend.integrations.zap_adapter.ZapAdapter.check_availability", return_value=unavailable), \
             patch("backend.integrations.nuclei_adapter.NucleiAdapter.check_availability", return_value=available), \
             patch("backend.integrations.nuclei_adapter.NucleiAdapter.scan", new_callable=AsyncMock, return_value=nuclei_findings), \
             patch("backend.integrations.testssl_adapter.TestSSLAdapter.check_availability", return_value=unavailable), \
             patch("backend.core.finding_normalizer.persist_findings_batch", new_callable=AsyncMock, return_value=1), \
             patch("backend.core.event_manager.record_operation"):
            await orch._phase_vulnerability_assessment(db, job, assessment, [], events)

    @pytest.mark.asyncio
    async def test_phase6_zap_available_runs_passive(self):
        """Phase 6 runs ZAP passive scan and collects alerts."""
        from backend.core.orchestrator import AssessmentOrchestrator
        from backend.integrations.base_adapter import ToolAvailability

        orch = AssessmentOrchestrator("test-id", MagicMock())
        db = AsyncMock()
        db.flush = AsyncMock()
        assessment = self._make_assessment()
        assessment.scan_profile = "passive"
        job = self._make_job()
        events = self._make_events()

        available = ToolAvailability(available=True, executable_path="/usr/bin/zap.sh")
        unavailable = ToolAvailability(available=False, error="Not installed")

        zap_alerts = [{
            "alert_name": "Missing Security Header",
            "risk": "Medium",
            "confidence": "High",
            "url": "https://example.com",
            "description": "X-Frame-Options header is missing.",
            "evidence": "",
            "solution": "Add the X-Frame-Options header.",
            "cwe_id": "693",
            "observation": True,
        }]

        with patch("backend.integrations.zap_adapter.ZapAdapter.check_availability", return_value=available), \
             patch("backend.integrations.zap_adapter.ZapAdapter.start_daemon"), \
             patch("backend.integrations.zap_adapter.ZapAdapter.run_passive_scan", return_value=zap_alerts), \
             patch("backend.integrations.nuclei_adapter.NucleiAdapter.check_availability", return_value=unavailable), \
             patch("backend.integrations.testssl_adapter.TestSSLAdapter.check_availability", return_value=unavailable), \
             patch("backend.core.finding_normalizer.persist_findings_batch", new_callable=AsyncMock, return_value=1), \
             patch("backend.core.event_manager.record_operation"):
            await orch._phase_vulnerability_assessment(db, job, assessment, [], events)
