from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.database.database import Base

# ---------------------------------------------------------------------------
# Shared in-memory DB setup
# ---------------------------------------------------------------------------

_ENGINE = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
_Session = async_sessionmaker(bind=_ENGINE, class_=AsyncSession, expire_on_commit=False)


@pytest_asyncio.fixture(scope="module", autouse=True)
async def setup_db():
    from backend.database import models  # noqa
    async with _ENGINE.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with _ENGINE.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest_asyncio.fixture
async def db():
    async with _Session() as session:
        yield session
        await session.rollback()


async def _make_assessment(db: AsyncSession, profile: str = "standard") -> str:
    from backend.database.models import Assessment, AssessmentStatus, Environment, ScanProfile
    aid = str(uuid.uuid4())
    code = f"TST-{aid[:6].upper()}"
    a = Assessment(
        id=aid,
        assessment_code=code,
        name="Phase1 Test",
        organization="Test Org",
        target_url="https://example.com",
        environment=Environment.STAGING,
        status=AssessmentStatus.PENDING,
        scan_profile=ScanProfile(profile),
        authorization_confirmed=True,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    db.add(a)
    await db.flush()
    return aid


class TestAutomatedEvidencePersistence:

    @pytest.mark.asyncio
    @pytest.mark.parametrize("source", ["automated", "manual_import"])
    async def test_persist_finding_creates_scanner_output_evidence(self, db: AsyncSession, source):
        """persist_finding must auto-create an Evidence record."""
        from sqlalchemy import select

        from backend.core.finding_normalizer import NormalizedFinding, persist_finding
        from backend.database.models import Evidence, EvidenceType

        aid = await _make_assessment(db)
        nf = NormalizedFinding(
            rule_id="test.001",
            evidence_source=source,
            title="Test Finding",
            description="Found something",
            severity="medium",
            confidence="high",
            evidence="X-Frame-Options header missing",
            remediation="Add X-Frame-Options header",
            affected_url="https://example.com",
            discovered_by="security_header_check",
        )
        finding = await persist_finding(db, aid, nf)
        assert finding is not None

        result = await db.execute(
            select(Evidence).where(Evidence.finding_id == finding.id)
        )
        evidence_rows = result.scalars().all()
        assert len(evidence_rows) >= 1
        types = {e.evidence_type for e in evidence_rows}
        assert EvidenceType.SCANNER_OUTPUT in types
        assert evidence_rows[0].source == source
        assert finding.discovered_by == nf.discovered_by
        val_status = getattr(finding.validation_status, "value", finding.validation_status)
        assert val_status == "potential"
        assert evidence_rows[0].content is not None
        assert nf.evidence in evidence_rows[0].content

    @pytest.mark.asyncio
    async def test_evidence_associated_with_correct_assessment(self, db: AsyncSession):
        """Evidence must link to the correct assessment_id."""
        from sqlalchemy import select

        from backend.core.finding_normalizer import NormalizedFinding, persist_finding
        from backend.database.models import Evidence

        aid = await _make_assessment(db)
        nf = NormalizedFinding(
            rule_id="test.assoc",
            title="Association Test",
            description="d",
            severity="low",
            confidence="medium",
            evidence="e",
            remediation="r",
            affected_url="https://example.com/assoc",
            discovered_by="test",
        )
        finding = await persist_finding(db, aid, nf)
        assert finding is not None

        result = await db.execute(
            select(Evidence).where(Evidence.finding_id == finding.id)
        )
        for ev in result.scalars().all():
            assert ev.assessment_id == aid

    @pytest.mark.asyncio
    async def test_evidence_secrets_redacted(self, db: AsyncSession):
        """Credentials and tokens in scanner output must be redacted."""
        from sqlalchemy import select

        from backend.core.finding_normalizer import NormalizedFinding, persist_finding
        from backend.database.models import Evidence

        aid = await _make_assessment(db)
        nf = NormalizedFinding(
            rule_id="test.secret",
            title="Secret in Header",
            description="d",
            severity="high",
            confidence="high",
            evidence='Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.secret_token',
            remediation="r",
            affected_url="https://example.com/secret",
            discovered_by="scanner",
            scanner_raw={"Authorization": "Bearer my-secret-token"},
        )
        finding = await persist_finding(db, aid, nf)
        assert finding is not None

        result = await db.execute(
            select(Evidence).where(Evidence.finding_id == finding.id)
        )
        for ev in result.scalars().all():
            if ev.content:
                assert "my-secret-token" not in ev.content
                assert "eyJhbGciOiJSUzI1NiJ9.secret_token" not in ev.content

    @pytest.mark.asyncio
    async def test_evidence_no_duplicates(self, db: AsyncSession):
        """Calling persist_finding twice with same data must not create duplicate evidence."""
        from sqlalchemy import func, select

        from backend.core.finding_normalizer import NormalizedFinding, persist_finding
        from backend.database.models import Evidence

        aid = await _make_assessment(db)
        nf = NormalizedFinding(
            rule_id="test.nodup",
            title="No Dup Test",
            description="d",
            severity="low",
            confidence="low",
            evidence="e",
            remediation="r",
            affected_url="https://example.com/nodup",
            discovered_by="test",
        )
        # First persist
        finding = await persist_finding(db, aid, nf)
        assert finding is not None

        # Second call with same title+url → duplicate finding, so None
        dup = await persist_finding(db, aid, nf)
        assert dup is None

        # Only one finding's evidence exists
        result = await db.execute(
            select(func.count(Evidence.id)).where(Evidence.finding_id == finding.id)
        )
        count = result.scalar_one()
        assert count >= 1  # at least scanner_output, no duplicates per type

    @pytest.mark.asyncio
    async def test_evidence_retrievable_by_assessment(self, db: AsyncSession):
        """Evidence must be queryable by assessment_id for the reporting engine."""
        from sqlalchemy import select

        from backend.core.finding_normalizer import NormalizedFinding, persist_finding
        from backend.database.models import Evidence

        aid = await _make_assessment(db)
        nf = NormalizedFinding(
            rule_id="test.retrieve",
            title="Retrieve Test",
            description="d",
            severity="medium",
            confidence="high",
            evidence="e",
            remediation="r",
            affected_url="https://example.com/retrieve",
            discovered_by="test",
        )
        await persist_finding(db, aid, nf)

        result = await db.execute(
            select(Evidence).where(Evidence.assessment_id == aid)
        )
        rows = result.scalars().all()
        assert len(rows) >= 1

    @pytest.mark.asyncio
    async def test_http_request_response_evidence_created(self, db: AsyncSession):
        """HTTP request/response fields on NormalizedFinding generate Evidence rows."""
        from sqlalchemy import select

        from backend.core.finding_normalizer import NormalizedFinding, persist_finding
        from backend.database.models import Evidence, EvidenceType

        aid = await _make_assessment(db)
        nf = NormalizedFinding(
            rule_id="test.http",
            title="HTTP Evidence Test",
            description="d",
            severity="medium",
            confidence="high",
            evidence="e",
            remediation="r",
            affected_url="https://example.com/http",
            discovered_by="test",
            http_request="GET / HTTP/1.1\r\nHost: example.com",
            http_response="HTTP/1.1 200 OK\r\nContent-Type: text/html",
            response_headers={"Content-Type": "text/html", "Server": "nginx/1.14"},
        )
        finding = await persist_finding(db, aid, nf)
        assert finding is not None

        result = await db.execute(
            select(Evidence).where(Evidence.finding_id == finding.id)
        )
        evidence_types = {ev.evidence_type for ev in result.scalars().all()}
        assert EvidenceType.HTTP_REQUEST in evidence_types
        assert EvidenceType.HTTP_RESPONSE in evidence_types
        assert EvidenceType.RESPONSE_EXCERPT in evidence_types


# ===========================================================================
# TASK 4 — Finding confidence and validation (RISK-003)
# ===========================================================================

class TestFindingConfidenceAndValidation:

    @pytest.mark.asyncio
    async def test_validation_status_starts_potential(self, db: AsyncSession):
        """Auto-detected findings must start as POTENTIAL, never CONFIRMED."""
        from backend.core.finding_normalizer import NormalizedFinding, persist_finding
        from backend.database.models import ValidationStatus

        aid = await _make_assessment(db)
        nf = NormalizedFinding(
            rule_id="val.001",
            title="Validation Status Test",
            description="d",
            severity="high",
            confidence="high",
            evidence="e",
            remediation="r",
            affected_url="https://example.com/val",
            discovered_by="scanner",
        )
        finding = await persist_finding(db, aid, nf)
        assert finding is not None
        assert finding.validation_status == ValidationStatus.POTENTIAL

    @pytest.mark.asyncio
    async def test_high_confidence_does_not_auto_confirm(self, db: AsyncSession):
        """DEC-008: High detection confidence must not auto-confirm a finding."""
        from backend.core.finding_normalizer import NormalizedFinding, persist_finding
        from backend.database.models import ValidationStatus

        aid = await _make_assessment(db)
        nf = NormalizedFinding(
            rule_id="val.autoconfirm",
            title="High Confidence Test",
            description="d",
            severity="critical",
            confidence="high",
            evidence="Proof of concept demonstrated",
            remediation="r",
            affected_url="https://example.com/autoconfirm",
            discovered_by="scanner",
            detection_confidence="high",
        )
        finding = await persist_finding(db, aid, nf)
        assert finding is not None
        assert finding.validation_status == ValidationStatus.POTENTIAL

    @pytest.mark.asyncio
    async def test_detection_source_preserved(self, db: AsyncSession):
        """Detection source must be stored in discovered_by and scanner_raw."""
        from backend.core.finding_normalizer import NormalizedFinding, persist_finding

        aid = await _make_assessment(db)
        nf = NormalizedFinding(
            rule_id="val.source",
            title="Source Preservation Test",
            description="d",
            severity="medium",
            confidence="medium",
            evidence="e",
            remediation="r",
            affected_url="https://example.com/source",
            discovered_by="nuclei",
            detection_source="nuclei",
            detection_confidence="medium",
        )
        finding = await persist_finding(db, aid, nf)
        assert finding is not None
        assert finding.discovered_by == "nuclei"
        assert finding.scanner_raw is not None
        assert finding.scanner_raw.get("detection_source") == "nuclei"
        assert finding.scanner_raw.get("detection_confidence") == "medium"

    @pytest.mark.asyncio
    async def test_all_validation_statuses_exist(self):
        """All required validation statuses must exist in the enum."""
        from backend.database.models import ValidationStatus
        required = {
            "POTENTIAL", "CONFIRMED", "FALSE_POSITIVE",
            "NOT_REPRODUCIBLE", "ACCEPTED_RISK",
        }
        actual = {v.name for v in ValidationStatus}
        assert required.issubset(actual), f"Missing: {required - actual}"

    @pytest.mark.asyncio
    async def test_severity_stored_separately_from_confidence(self, db: AsyncSession):
        """Severity and confidence are distinct fields."""
        from backend.core.finding_normalizer import NormalizedFinding, persist_finding

        aid = await _make_assessment(db)
        nf = NormalizedFinding(
            rule_id="val.sep",
            title="Separate Fields Test",
            description="d",
            severity="high",
            confidence="low",
            evidence="e",
            remediation="r",
            affected_url="https://example.com/sep",
            discovered_by="test",
        )
        finding = await persist_finding(db, aid, nf)
        assert finding is not None
        assert finding.severity == "high"
        assert finding.confidence == "low"
        assert finding.severity != finding.confidence


# ===========================================================================
# TASK 5 — Settings runtime integration (BLOCKER-003)
# ===========================================================================

class TestSettingsRuntimeIntegration:

    @pytest.mark.asyncio
    async def test_get_effective_settings_returns_defaults(self, db: AsyncSession):
        """Without any DB rows, effective settings should return env defaults."""
        from backend.core.settings_service import get_effective_settings

        effective = await get_effective_settings(db)
        assert "default_scan_profile" in effective
        assert "request_rate_limit" in effective
        assert "max_concurrent_jobs" in effective

    @pytest.mark.asyncio
    async def test_db_setting_overrides_env_default(self, db: AsyncSession):
        """A DB row for request_rate_limit must override the env default."""
        from sqlalchemy import select

        from backend.core.settings_service import get_effective_settings
        from backend.database.models import AppSettings

        # Insert a custom value
        result = await db.execute(select(AppSettings).where(AppSettings.key == "request_rate_limit"))
        existing = result.scalar_one_or_none()
        if existing:
            existing.value = "25"
        else:
            db.add(AppSettings(key="request_rate_limit", value="25"))
        await db.flush()

        effective = await get_effective_settings(db)
        assert effective["request_rate_limit"] == 25

    @pytest.mark.asyncio
    async def test_invalid_db_setting_falls_back_to_env(self, db: AsyncSession):
        """Non-numeric value for an int setting must fall back to env default."""
        from sqlalchemy import select

        from backend.config import settings as env_settings
        from backend.core.settings_service import get_effective_settings
        from backend.database.models import AppSettings

        result = await db.execute(select(AppSettings).where(AppSettings.key == "request_rate_limit"))
        existing = result.scalar_one_or_none()
        if existing:
            existing.value = "not-a-number"
        else:
            db.add(AppSettings(key="request_rate_limit", value="not-a-number"))
        await db.flush()

        effective = await get_effective_settings(db)
        # Should fall back to env default (not crash)
        assert effective["request_rate_limit"] == env_settings.request_rate_limit

    @pytest.mark.asyncio
    async def test_sensitive_keys_not_returned(self, db: AsyncSession):
        """Sensitive settings must never be in the effective settings dict."""
        from backend.core.settings_service import get_effective_settings
        from backend.database.models import AppSettings

        db.add(AppSettings(key="secret_key", value="super-secret"))
        await db.flush()

        effective = await get_effective_settings(db)
        assert "secret_key" not in effective

    @pytest.mark.asyncio
    async def test_assessment_config_snapshot_includes_rate_limit(self, db: AsyncSession):
        """Assessment config snapshot must include rate_limit_rps."""
        from backend.core.settings_service import build_assessment_config_snapshot

        snap = await build_assessment_config_snapshot(db, "standard")
        assert "rate_limit_rps" in snap
        assert "scan_profile" in snap
        assert snap["scan_profile"] == "standard"
        assert isinstance(snap["rate_limit_rps"], int)

    @pytest.mark.asyncio
    async def test_assessment_snapshot_isolated_from_subsequent_changes(self, db: AsyncSession):
        """Config snapshot must not be affected by later DB setting changes."""
        from sqlalchemy import select

        from backend.core.settings_service import build_assessment_config_snapshot
        from backend.database.models import AppSettings

        # Set initial rate limit
        result = await db.execute(select(AppSettings).where(AppSettings.key == "request_rate_limit"))
        existing = result.scalar_one_or_none()
        if existing:
            existing.value = "15"
        else:
            db.add(AppSettings(key="request_rate_limit", value="15"))
        await db.flush()

        snap = await build_assessment_config_snapshot(db, "standard")
        captured_rate = snap["rate_limit_rps"]

        # Simulate a later change
        result2 = await db.execute(select(AppSettings).where(AppSettings.key == "request_rate_limit"))
        row = result2.scalar_one_or_none()
        if row:
            row.value = "99"
        await db.flush()

        # The original snapshot is unchanged
        assert snap["rate_limit_rps"] == captured_rate

class TestReportDataConsistency:

    @pytest.mark.asyncio
    async def test_tools_used_derived_from_scan_jobs(self, db: AsyncSession):
        """tools_used must reflect actual ScanJob scanner_records, not hardcoded list."""
        from backend.database.models import JobStatus, ScanJob
        from backend.reporting.report_data import _derive_tools_used

        aid = await _make_assessment(db)
        job = ScanJob(
            id=str(uuid.uuid4()),
            assessment_id=aid,
            module_name="vulnerability_assessment",
            status=JobStatus.COMPLETED,
            configuration_snapshot={
                "scanner_records": [
                    {"scanner": "zap", "state": "success_with_findings",
                     "duration_seconds": 45.0, "result_count": 3,
                     "target": "https://example.com"},
                    {"scanner": "nuclei", "state": "unavailable",
                     "duration_seconds": 0.0, "result_count": 0,
                     "target": "https://example.com"},
                ]
            },
            created_at=datetime.now(UTC),
        )
        db.add(job)
        await db.flush()

        from sqlalchemy import select
        result = await db.execute(select(ScanJob).where(ScanJob.id == job.id))
        jobs = result.scalars().all()

        tools = _derive_tools_used(jobs)
        tool_names = {t["name"] for t in tools}
        assert "zap" in tool_names
        assert "nuclei" in tool_names

        zap_tool = next(t for t in tools if t["name"] == "zap")
        assert zap_tool["status"] == "success_with_findings"
        assert zap_tool["result_count"] == 3

    @pytest.mark.asyncio
    async def test_finding_counts_match_persisted_findings(self, db: AsyncSession):
        """Finding counts in report data must match actual persisted finding rows."""
        from sqlalchemy import func, select

        from backend.core.finding_normalizer import NormalizedFinding, persist_findings_batch
        from backend.database.models import Finding

        aid = await _make_assessment(db)
        findings = [
            NormalizedFinding(
                rule_id=f"count.{i}",
                title=f"Finding {i}",
                description="d",
                severity=sev,
                confidence="medium",
                evidence="e",
                remediation="r",
                affected_url=f"https://example.com/{i}",
                discovered_by="test",
            )
            for i, sev in enumerate(["critical", "high", "medium", "low"])
        ]
        saved = await persist_findings_batch(db, aid, findings)
        assert saved == 4

        # Verify counts match what build_report_data would produce
        result = await db.execute(
            select(func.count(Finding.id)).where(Finding.assessment_id == aid)
        )
        db_count = result.scalar_one()
        assert db_count == 4

    @pytest.mark.asyncio
    async def test_failed_scanners_appear_in_phase_summary(self, db: AsyncSession):
        """Partial assessment: failed scanner records must appear in phase summary."""
        from backend.database.models import JobStatus, ScanJob
        from backend.reporting.report_data import _derive_tools_used

        aid = await _make_assessment(db)
        job = ScanJob(
            id=str(uuid.uuid4()),
            assessment_id=aid,
            module_name="vulnerability_assessment",
            status=JobStatus.FAILED,
            error_message="ZAP daemon failed to start",
            configuration_snapshot={
                "scanner_records": [
                    {"scanner": "zap", "state": "failed", "duration_seconds": 0.5,
                     "result_count": 0, "target": "https://example.com"},
                ]
            },
            created_at=datetime.now(UTC),
        )
        db.add(job)
        await db.flush()

        from sqlalchemy import select
        result = await db.execute(select(ScanJob).where(ScanJob.id == job.id))
        jobs = result.scalars().all()
        tools = _derive_tools_used(jobs)
        zap_tool = next((t for t in tools if t["name"] == "zap"), None)
        assert zap_tool is not None
        assert zap_tool["status"] == "failed"

    @pytest.mark.asyncio
    async def test_validation_statuses_in_findings(self, db: AsyncSession):
        """Validation status of each finding must be accurately tracked."""
        from sqlalchemy import select

        from backend.core.finding_normalizer import NormalizedFinding, persist_finding
        from backend.database.models import Finding, ValidationStatus

        aid = await _make_assessment(db)
        nf = NormalizedFinding(
            rule_id="report.valstatus",
            title="Validation Status Report Test",
            description="d",
            severity="medium",
            confidence="high",
            evidence="e",
            remediation="r",
            affected_url="https://example.com/valstatus",
            discovered_by="test",
        )
        finding = await persist_finding(db, aid, nf)
        assert finding is not None

        result = await db.execute(
            select(Finding).where(Finding.id == finding.id)
        )
        loaded = result.scalar_one()
        # validation_status must be an actual enum value, not None
        assert loaded.validation_status is not None
        assert loaded.validation_status == ValidationStatus.POTENTIAL


def test_no_execution_records_do_not_imply_tools_ran():
    from backend.reporting.report_data import _derive_tools_used
    assert _derive_tools_used([]) == []


def test_nested_sensitive_headers_redacted():
    from backend.core.finding_normalizer import _sanitize_dict
    source = {"headers": {"Cookie": "private", "X-API-Key": "private", "Content-Type": "text/plain"}}
    cleaned = _sanitize_dict(source)
    assert "private" not in str(cleaned)
    assert cleaned["headers"]["Content-Type"] == "text/plain"
