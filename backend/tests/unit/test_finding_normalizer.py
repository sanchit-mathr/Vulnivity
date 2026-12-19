"""Unit tests for the finding normalizer."""

from datetime import UTC

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from backend.core.finding_normalizer import (
    NormalizedFinding,
    persist_finding,
    persist_findings_batch,
)
from backend.database.database import Base
from backend.database.models import Assessment, AssessmentStatus, Environment, ScanProfile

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


@pytest_asyncio.fixture
async def assessment_id(db: AsyncSession) -> str:
    import uuid
    from datetime import datetime
    a = Assessment(
        id=str(uuid.uuid4()),
        assessment_code="TEST-001",
        name="Normalizer Test",
        organization="Test",
        target_url="https://example.com",
        environment=Environment.STAGING,
        status=AssessmentStatus.RUNNING,
        scan_profile=ScanProfile.PASSIVE,
        authorization_confirmed=True,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    db.add(a)
    await db.flush()
    return a.id


def _make_finding(rule_id="SH-001", url="https://example.com") -> NormalizedFinding:
    return NormalizedFinding(
        rule_id=rule_id,
        title=f"Test finding {rule_id}",
        description="Test description",
        severity="medium",
        confidence="high",
        evidence="Test evidence",
        remediation="Test remediation",
        affected_url=url,
        discovered_by="test",
    )


@pytest.mark.asyncio
async def test_persist_finding_creates_record(db: AsyncSession, assessment_id: str):
    nf = _make_finding()
    result = await persist_finding(db, assessment_id, nf)
    assert result is not None
    assert result.finding_code.startswith("VAPT-")
    assert result.title == nf.title
    assert result.validation_status == "potential"


@pytest.mark.asyncio
async def test_duplicate_finding_skipped(db: AsyncSession, assessment_id: str):
    nf = _make_finding(rule_id="SH-DUP")
    first = await persist_finding(db, assessment_id, nf)
    second = await persist_finding(db, assessment_id, nf)
    assert first is not None
    assert second is None   # duplicate skipped


@pytest.mark.asyncio
async def test_different_urls_not_deduped(db: AsyncSession, assessment_id: str):
    nf1 = _make_finding(rule_id="SH-URL", url="https://example.com/page1")
    nf2 = _make_finding(rule_id="SH-URL", url="https://example.com/page2")
    r1 = await persist_finding(db, assessment_id, nf1)
    r2 = await persist_finding(db, assessment_id, nf2)
    assert r1 is not None
    assert r2 is not None


@pytest.mark.asyncio
async def test_persist_batch_returns_count(db: AsyncSession, assessment_id: str):
    findings = [
        _make_finding(rule_id=f"BATCH-{i:02d}", url=f"https://example.com/batch/{i}")
        for i in range(5)
    ]
    saved = await persist_findings_batch(db, assessment_id, findings)
    assert saved == 5


@pytest.mark.asyncio
async def test_severity_mapping(db: AsyncSession, assessment_id: str):
    for severity in ("critical", "high", "medium", "low", "informational"):
        nf = NormalizedFinding(
            rule_id=f"SEV-{severity}",
            title=f"Severity {severity}",
            description="d", severity=severity, confidence="high",
            evidence="e", remediation="r", affected_url=f"https://example.com/{severity}",
        )
        result = await persist_finding(db, assessment_id, nf)
        assert result is not None
        assert result.severity == severity
