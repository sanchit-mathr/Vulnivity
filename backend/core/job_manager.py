"""
Background Job Manager.

Manages the lifecycle of assessment scan jobs using Python asyncio.
Responsibilities:
- Enforce max concurrent job limit
- Run orchestrator tasks as background asyncio tasks
- Track running tasks so they can be canceled
- Recover stale (RUNNING) jobs on application startup
- Persist all state changes to the database

Design: single process, no worker queues needed for local deployment.
A job abstraction is used so a separate worker process can be introduced later.
"""

import asyncio
import logging
from collections.abc import Coroutine
from datetime import UTC, datetime
from typing import Any

from backend.config import settings

logger = logging.getLogger("Vulnivity.core.job_manager")


class JobManager:
    """
    Singleton-style manager that tracks running asyncio Tasks by job_id.
    The actual work is done by coroutines passed in from the orchestrator.
    """

    def __init__(self, max_concurrent: int | None = None) -> None:
        self._explicit_max_concurrent = max_concurrent is not None
        self._max_concurrent = max_concurrent or settings.max_concurrent_jobs
        # job_id → asyncio.Task
        self._running: dict[str, asyncio.Task] = {}
        # job_id → lightweight in-memory liveness/progress snapshot (no DB spam)
        self._runtime_state: dict[str, dict[str, Any]] = {}
        self._lock = asyncio.Lock()
        self._watchdog_task: asyncio.Task[None] | None = None
        self._watchdog_stop: asyncio.Event | None = None
        self._stale_warned: set[str] = set()

    def update_runtime_state(self, job_id: str | None, **fields: Any) -> None:
        """Update in-memory worker heartbeat and progress metadata for an active job."""
        if not job_id:
            return
        now_iso = datetime.now(UTC).isoformat()
        state = self._runtime_state.setdefault(job_id, {})
        state["last_heartbeat_at"] = now_iso
        for key, value in fields.items():
            if value is not None or key in {
                "current_tool",
                "current_asset",
                "current_step",
                "operation_started_at",
                "completed_units",
                "total_units",
                "unit_label",
            }:
                state[key] = value

    def get_runtime_state(self, job_id: str | None) -> dict[str, Any]:
        """Return a shallow copy of the current in-memory liveness snapshot for a job."""
        if not job_id:
            return {}
        return dict(self._runtime_state.get(job_id) or {})

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @property
    def running_count(self) -> int:
        return len(self._running)

    @property
    def running_job_ids(self) -> list[str]:
        return list(self._running.keys())

    async def submit(
        self,
        job_id: str,
        coro: Coroutine[Any, Any, None],
        max_concurrent: int | None = None,
    ) -> bool:
        """
        Submit a coroutine to run as a background job.
        Returns False if the concurrency limit is already reached.
        """
        limit = max_concurrent if (max_concurrent is not None and max_concurrent > 0) else self._max_concurrent
        async with self._lock:
            if len(self._running) >= limit:
                logger.warning(
                    "Job %s rejected: concurrency limit %d reached",
                    job_id,
                    limit,
                )
                return False

            if job_id in self._running:
                logger.warning("Job %s is already running", job_id)
                return False

            task = asyncio.create_task(
                self._run_with_cleanup(job_id, coro),
                name=f"job-{job_id}",
            )
            self._running[job_id] = task

            # A task canceled before its first tick never enters the worker's finally.
            def release_unstarted(done: asyncio.Task) -> None:
                if self._running.get(job_id) is done:
                    self._running.pop(job_id)
                    coro.close()
                    logger.info("job=%s code=JOB-CANCELED stage=before_start", job_id)

            task.add_done_callback(release_unstarted)
            logger.info("Job %s submitted (%d running)", job_id, len(self._running))
            return True

    async def cancel(self, job_id: str) -> bool:
        """
        Cancel a running job. Returns True if the job was found and canceled.
        """
        async with self._lock:
            task = self._running.get(job_id)
            if task is None:
                logger.warning("Cancel requested for unknown job %s", job_id)
                return False

            if task.done():
                self._running.pop(job_id, None)
                return False

            task.cancel()
            logger.info("Cancellation requested for job %s", job_id)
            return True

    def is_running(self, job_id: str) -> bool:
        task = self._running.get(job_id)
        return task is not None and not task.done()

    async def wait_for(self, job_id: str, timeout: float | None = None) -> None:
        task = self._running.get(job_id)
        if task is not None and not task.done():
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=timeout)
            except (TimeoutError, asyncio.CancelledError):
                pass

    async def cancel_all(self) -> None:
        """Cancel all running jobs. Called during application shutdown."""
        async with self._lock:
            job_ids = list(self._running.keys())

        for job_id in job_ids:
            await self.cancel(job_id)

        # Give tasks a moment to complete their cancellation handlers
        if self._running:
            await asyncio.gather(*list(self._running.values()), return_exceptions=True)
        logger.info("All jobs canceled")

    def start_watchdog(
        self,
        db_session_factory: Any,
        *,
        interval_seconds: float = 60.0,
        stale_heartbeat_seconds: float = 90.0,
        grace_seconds: float = 10.0,
    ) -> None:
        """Start periodic background check for dead or stalled live workers."""
        if self._watchdog_task is not None and not self._watchdog_task.done():
            return
        self._watchdog_stop = asyncio.Event()
        self._watchdog_task = asyncio.create_task(
            self._watchdog_loop(
                db_session_factory,
                self._watchdog_stop,
                interval_seconds=interval_seconds,
                stale_heartbeat_seconds=stale_heartbeat_seconds,
                grace_seconds=grace_seconds,
            ),
            name="worker-watchdog",
        )
        logger.info(
            "Worker responsiveness watchdog started (interval=%.0fs, stale_after=%.0fs)",
            interval_seconds,
            stale_heartbeat_seconds,
        )

    async def stop_watchdog(self) -> None:
        """Stop the periodic worker watchdog cleanly."""
        if self._watchdog_stop is not None:
            self._watchdog_stop.set()
        if self._watchdog_task is not None:
            if not self._watchdog_task.done():
                self._watchdog_task.cancel()
                try:
                    await self._watchdog_task
                except asyncio.CancelledError:
                    pass
            self._watchdog_task = None
        self._watchdog_stop = None

    async def _watchdog_loop(
        self,
        db_session_factory: Any,
        stop_event: asyncio.Event,
        *,
        interval_seconds: float,
        stale_heartbeat_seconds: float,
        grace_seconds: float,
    ) -> None:
        while not stop_event.is_set():
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval_seconds)
                break
            except TimeoutError:
                pass
            try:
                await self.run_watchdog_tick(
                    db_session_factory,
                    stale_heartbeat_seconds=stale_heartbeat_seconds,
                    grace_seconds=grace_seconds,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Worker watchdog tick failed: %s", type(exc).__name__)

    async def run_watchdog_tick(
        self,
        db_session_factory: Any,
        *,
        stale_heartbeat_seconds: float = 90.0,
        grace_seconds: float = 10.0,
    ) -> dict[str, int]:
        """
        Check all RUNNING assessments/jobs once.
        - Orphaned rows (no live asyncio task after grace window) are marked FAILED (JOB-ORPHANED)
          so the UI never stays stuck on RUNNING / Worker: Unresponsive.
        - Live tasks whose heartbeat stalled beyond stale_heartbeat_seconds emit one warning event.
        """
        from sqlalchemy import select

        from backend.database.models import (
            ActivityLog,
            Assessment,
            AssessmentStatus,
            EventSeverity,
            JobStatus,
            ScanJob,
        )

        now = datetime.now(UTC)
        recovered = 0
        warned = 0

        async with db_session_factory() as db:
            running_assessments = list(
                (
                    await db.execute(
                        select(Assessment).where(Assessment.status == AssessmentStatus.RUNNING)
                    )
                ).scalars().all()
            )
            running_jobs = list(
                (
                    await db.execute(
                        select(ScanJob).where(ScanJob.status == JobStatus.RUNNING)
                    )
                ).scalars().all()
            )
            jobs_by_assessment: dict[str, list[ScanJob]] = {}
            for job in running_jobs:
                jobs_by_assessment.setdefault(job.assessment_id, []).append(job)

            def _age_seconds(ts: datetime | None) -> float | None:
                if ts is None:
                    return None
                aware = ts if ts.tzinfo else ts.replace(tzinfo=UTC)
                return (now - aware).total_seconds()

            for assessment in running_assessments:
                a_jobs = jobs_by_assessment.get(assessment.id, [])
                orch_job = next((j for j in a_jobs if j.module_name == "orchestrator"), None)
                orch_id = orch_job.id if orch_job else None
                age = _age_seconds(assessment.started_at or (orch_job.started_at if orch_job else None))
                is_alive = self.is_running(orch_id) if orch_id else False

                if not is_alive:
                    # Wait out submission grace period before calling a freshly queued scan orphaned
                    if age is not None and age < grace_seconds:
                        continue
                    for job in a_jobs:
                        job.status = JobStatus.FAILED
                        job.completed_at = now
                        job.configuration_snapshot = {
                            **(job.configuration_snapshot or {}),
                            "error_code": "JOB-ORPHANED",
                        }
                        job.error_message = (
                            "Worker stopped unexpectedly and was recovered by the responsiveness watchdog."
                        )
                        j_age = _age_seconds(job.started_at)
                        if j_age is not None:
                            job.duration_seconds = round(max(0.0, j_age), 3)
                    assessment.status = AssessmentStatus.FAILED
                    assessment.completed_at = now
                    db.add(
                        ActivityLog(
                            assessment_id=assessment.id,
                            job_id=orch_id,
                            event_type="worker_watchdog_recovered",
                            message=(
                                "Responsiveness watchdog detected that the worker stopped unexpectedly "
                                "and marked this assessment failed so it can be retested."
                            ),
                            severity=EventSeverity.ERROR,
                            timestamp=now,
                        )
                    )
                    if orch_id:
                        self._stale_warned.discard(orch_id)
                    recovered += 1
                    logger.warning(
                        "Watchdog recovered orphaned assessment=%s orchestrator_job=%s",
                        assessment.id,
                        orch_id,
                    )
                    continue

                # Worker task exists — verify heartbeat freshness without killing active tool waits
                if orch_id is None:
                    continue
                runtime = self.get_runtime_state(orch_id)
                hb_raw = runtime.get("last_heartbeat_at")
                hb_age: float | None = None
                if isinstance(hb_raw, str):
                    try:
                        hb_dt = datetime.fromisoformat(hb_raw.replace("Z", "+00:00"))
                        hb_age = _age_seconds(hb_dt)
                    except ValueError:
                        hb_age = None
                if hb_age is not None and hb_age > stale_heartbeat_seconds:
                    if orch_id not in self._stale_warned:
                        self._stale_warned.add(orch_id)
                        warned += 1
                        db.add(
                            ActivityLog(
                                assessment_id=assessment.id,
                                job_id=orch_id,
                                event_type="worker_heartbeat_stale",
                                message=(
                                    f"Worker heartbeat delayed ({int(hb_age)}s). "
                                    "The event loop or an active operation may be blocked."
                                ),
                                severity=EventSeverity.WARNING,
                                timestamp=now,
                            )
                        )
                        logger.warning(
                            "Watchdog detected stale heartbeat for assessment=%s job=%s age=%.1fs",
                            assessment.id,
                            orch_id,
                            hb_age,
                        )
                elif hb_age is not None and orch_id in self._stale_warned:
                    self._stale_warned.discard(orch_id)

            # Recover any orphaned RUNNING ScanJobs whose assessment is no longer RUNNING
            running_assessment_ids = {a.id for a in running_assessments}
            for job in running_jobs:
                if job.assessment_id in running_assessment_ids:
                    continue
                j_age = _age_seconds(job.started_at)
                if j_age is not None and j_age < grace_seconds:
                    continue
                if job.module_name == "orchestrator" and self.is_running(job.id):
                    continue
                job.status = JobStatus.FAILED
                job.completed_at = now
                job.configuration_snapshot = {
                    **(job.configuration_snapshot or {}),
                    "error_code": "JOB-ORPHANED",
                }
                job.error_message = (
                    "Job remained RUNNING after its assessment exited and was recovered by the watchdog."
                )
                if j_age is not None:
                    job.duration_seconds = round(max(0.0, j_age), 3)
                recovered += 1

            if recovered or warned:
                await db.commit()

        return {"recovered": recovered, "warned": warned}

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    async def _run_with_cleanup(
        self,
        job_id: str,
        coro: Coroutine[Any, Any, None],
    ) -> None:
        try:
            await coro
            logger.info("job=%s event=worker_returned", job_id)
        except asyncio.CancelledError:
            logger.info("job=%s code=JOB-CANCELED", job_id)
            raise
        except Exception as exc:
            err_lower = str(exc).lower()
            hint = (
                "sqlite_locked" if "locked" in err_lower or "busy" in err_lower
                else "sqlite_readonly" if "readonly" in err_lower
                else "schema" if "no such column" in err_lower or "no such table" in err_lower
                else "other"
            )
            logger.error(
                "job=%s event=worker_failed code=JOB-WORKER exception=%s hint=%s",
                job_id,
                type(exc).__name__,
                hint,
            )
        finally:
            async with self._lock:
                self._running.pop(job_id, None)
                self._runtime_state.pop(job_id, None)
                self._stale_warned.discard(job_id)
            logger.info("Job %s cleaned up (%d still running)", job_id, len(self._running))


# Application-wide singleton — created at module import, used in app lifespan
_job_manager: JobManager | None = None


def get_job_manager() -> JobManager:
    global _job_manager
    if _job_manager is None:
        _job_manager = JobManager()
    return _job_manager
