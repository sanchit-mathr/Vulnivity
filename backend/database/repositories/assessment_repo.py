"""
Assessment repository — database access layer for assessments.
All queries go through this module; route handlers do not write SQL directly.
"""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from backend.database.models import Assessment, AssessmentStatus


class AssessmentRepository:
    def __init__(self, db: AsyncSession) -> None:
        self._db = db

    async def create(self, data: dict[str, Any]) -> Assessment:
        assessment = Assessment(**data)
        self._db.add(assessment)
        await self._db.flush()
        await self._db.refresh(assessment)
        return assessment

    async def get_by_id(self, assessment_id: str) -> Assessment | None:
        result = await self._db.execute(
            select(Assessment)
            .where(Assessment.id == assessment_id)
            .options(
                selectinload(Assessment.scope_entries),
                selectinload(Assessment.scan_jobs),
            )
        )
        return result.scalar_one_or_none()

    async def get_all(
        self,
        skip: int = 0,
        limit: int = 50,
        status: AssessmentStatus | None = None,
    ) -> list[Assessment]:
        from sqlalchemy.orm import selectinload
        query = (
            select(Assessment)
            .options(selectinload(Assessment.scope_entries))
            .order_by(Assessment.created_at.desc(), Assessment.id.desc())
        )
        if status is not None:
            query = query.where(Assessment.status == status)
        query = query.offset(skip).limit(limit)
        result = await self._db.execute(query)
        return list(result.scalars().all())

    async def count(self, status: AssessmentStatus | None = None) -> int:
        query = select(func.count(Assessment.id))
        if status is not None:
            query = query.where(Assessment.status == status)
        result = await self._db.execute(query)
        return result.scalar_one()

    async def update(self, assessment_id: str, data: dict[str, Any]) -> Assessment | None:
        assessment = await self.get_by_id(assessment_id)
        if assessment is None:
            return None
        for key, value in data.items():
            setattr(assessment, key, value)
        assessment.updated_at = datetime.now(timezone.utc)
        await self._db.flush()
        await self._db.refresh(assessment)
        return assessment

    async def delete(self, assessment_id: str) -> bool:
        assessment = await self.get_by_id(assessment_id)
        if assessment is None:
            return False
        await self._db.delete(assessment)
        await self._db.flush()
        return True

    async def get_stats(self) -> dict[str, int]:
        total = await self.count()
        running = await self.count(AssessmentStatus.RUNNING)
        completed = await self.count(AssessmentStatus.COMPLETED)
        failed = await self.count(AssessmentStatus.FAILED)
        return {
            "total": total,
            "running": running,
            "completed": completed,
            "failed": failed,
            "pending": await self.count(AssessmentStatus.PENDING),
        }
