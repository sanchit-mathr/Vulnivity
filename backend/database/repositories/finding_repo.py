"""Finding repository — database access layer for findings."""

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from backend.database.models import Finding, Severity, ValidationStatus


class FindingRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def create(self, data: dict[str, Any]) -> Finding:
        finding = Finding(**data)
        self._db.add(finding)
        await self._db.flush()
        await self._db.refresh(finding)
        return finding

    async def get_by_id(self, finding_id: str) -> Finding | None:
        result = await self._db.execute(
            select(Finding)
            .where(Finding.id == finding_id)
            .options(
                selectinload(Finding.evidence_items),
                selectinload(Finding.remediation),
            )
        )
        return result.scalar_one_or_none()

    async def get_all(
        self,
        assessment_id: str | None = None,
        severity: Severity | None = None,
        validation_status: ValidationStatus | None = None,
        skip: int = 0,
        limit: int = 100,
    ) -> list[Finding]:
        query = self._filtered(assessment_id, severity, validation_status)
        return await self._page(query, skip, limit)

    @staticmethod
    def _filtered(assessment_id, severity, validation_status, search=None,
                  category=None, source=None, asset=None, endpoint=None):
        query = select(Finding)
        if assessment_id:
            query = query.where(Finding.assessment_id == assessment_id)
        if severity:
            query = query.where(Finding.severity == severity)
        if validation_status:
            query = query.where(Finding.validation_status == validation_status)
        for column, value in ((Finding.vulnerability_type, category),
                              (Finding.discovered_by, source),
                              (Finding.affected_asset, asset),
                              (Finding.affected_endpoint, endpoint)):
            if value:
                query = query.where(column.icontains(value, autoescape=True))
        if search:
            query = query.where(
                Finding.title.icontains(search, autoescape=True)
                | Finding.finding_code.icontains(search, autoescape=True)
                | Finding.affected_endpoint.icontains(search, autoescape=True)
            )
        return query

    async def review_page(self, skip: int, limit: int, **filters) -> tuple[list[Finding], int]:
        query = self._filtered(**filters)
        total = await self._db.scalar(query.with_only_columns(func.count(Finding.id)))
        return await self._page(query, skip, limit), total or 0

    async def _page(self, query, skip: int, limit: int) -> list[Finding]:
        query = query.order_by(Finding.created_at.desc(), Finding.id)
        query = query.offset(skip).limit(limit)
        result = await self._db.execute(query)
        return list(result.scalars().all())

    async def get_severity_stats(self, assessment_id: str | None = None) -> dict[str, int]:
        stats: dict[str, int] = {}
        for sev in Severity:
            query = select(func.count(Finding.id)).where(Finding.severity == sev)
            if assessment_id:
                query = query.where(Finding.assessment_id == assessment_id)
            result = await self._db.execute(query)
            stats[sev.value] = result.scalar_one()
        return stats

    async def update(self, finding_id: str, data: dict[str, Any]) -> Finding | None:
        finding = await self.get_by_id(finding_id)
        if finding is None:
            return None
        for key, value in data.items():
            setattr(finding, key, value)
        await self._db.flush()
        await self._db.refresh(finding)
        return finding

    async def delete(self, finding_id: str) -> bool:
        finding = await self.get_by_id(finding_id)
        if finding is None:
            return False
        await self._db.delete(finding)
        await self._db.flush()
        return True

    async def next_finding_code(self, assessment_id: str) -> str:
        result = await self._db.execute(
            select(func.count(Finding.id)).where(Finding.assessment_id == assessment_id)
        )
        count = result.scalar_one()
        return f"VAPT-{count + 1:03d}"
